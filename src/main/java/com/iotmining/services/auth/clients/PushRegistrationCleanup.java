package com.iotmining.services.auth.clients;

import com.iotmining.services.auth.configuration.PushCleanupProperties;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.services.MobileSessionsEnded;
import com.iotmining.services.auth.util.JwtTokenProvider;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * Removes the push registrations of phones whose mobile session ended, in
 * notification-service: the phone's registration when its session ends, all
 * of the user's phones when all sessions end.
 *
 * <p>Runs once the change is committed, in the background. A response of
 * auth-service never waits for it and never depends on it. A removal that
 * fails is tried again after a pause, a few times, and then given up, logged
 * with the user id and counted in {@code auth_push_cleanup_total}. Before each
 * attempt for one phone, the removal is dropped if that phone has signed in
 * to the same user again in the meantime.</p>
 *
 * <p>Every attempt names the instant the change was committed
 * ({@code registeredBefore}, epoch milliseconds), taken once when the change
 * is handed over and kept for the retries. notification-service then keeps
 * a registration renewed at or after that instant, so a phone that registers
 * again after the change keeps its registration even when a retry arrives
 * late.</p>
 */
@Slf4j
@Component
public class PushRegistrationCleanup implements DisposableBean {

    enum Result { REMOVED, SKIPPED, REJECTED, FAILED, DROPPED }

    /** One removal: what ended, and the instant the change was committed. */
    private record Removal(MobileSessionsEnded event, Instant endedAt) { }

    private static final String PATH = "/api/notifications/internal/push/users/%s/installations";
    private static final String ISSUER = "auth-service";
    private static final String SUBJECT = "push-cleanup";
    private static final String AUDIENCE = "notification-service";
    private static final int TOKEN_TTL_MINUTES = 5;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(1);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration SHUTDOWN_WAIT = Duration.ofSeconds(3);
    private static final int BACKOFF_FACTOR = 4;
    private static final int THREADS = 2;
    private static final int DEFAULT_MAX_PENDING = 10_000;
    private static final Pattern UUID_FORMAT = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    private final String baseUrl;
    private final PushCleanupProperties properties;
    private final RefreshTokenRepository refreshTokens;
    private final Clock clock;
    private final int maxPending;
    private final HttpClient http;
    private final ScheduledThreadPoolExecutor executor;
    private final AtomicInteger pending = new AtomicInteger();
    private final Map<Result, Counter> deviceCounters = new EnumMap<>(Result.class);
    private final Map<Result, Counter> userCounters = new EnumMap<>(Result.class);

    @Autowired
    public PushRegistrationCleanup(@Value("${notification.service.url}") String baseUrl,
                                   PushCleanupProperties properties, RefreshTokenRepository refreshTokens,
                                   Clock clock, MeterRegistry meters) {
        this(baseUrl, properties, refreshTokens, clock, meters, DEFAULT_MAX_PENDING);
    }

    PushRegistrationCleanup(String baseUrl, PushCleanupProperties properties, RefreshTokenRepository refreshTokens,
                            Clock clock, MeterRegistry meters, int maxPending) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.properties = properties;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
        this.maxPending = maxPending;
        this.http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        this.executor = new ScheduledThreadPoolExecutor(THREADS, daemonThreads());
        this.executor.setRemoveOnCancelPolicy(true);
        this.executor.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
        for (Result result : Result.values()) {
            deviceCounters.put(result, counter(meters, "device", result));
            userCounters.put(result, counter(meters, "user", result));
        }
    }

    /**
     * Called once the change that ended the sessions is committed (at once
     * when there was no transaction); takes the commit instant here, once.
     * Never throws: the change is committed already.
     */
    @TransactionalEventListener(fallbackExecution = true)
    public void onSessionsEnded(MobileSessionsEnded event) {
        try {
            if (properties.enabled()) {
                submit(new Removal(event, clock.instant()), 1, Duration.ZERO);
            }
        } catch (RuntimeException e) {
            finish(event, Result.DROPPED, 0, e.getClass().getSimpleName());
        }
    }

    private void submit(Removal removal, int attempt, Duration delay) {
        if (pending.incrementAndGet() > maxPending) {
            pending.decrementAndGet();
            finish(removal.event(), Result.DROPPED, attempt - 1, "too many pending");
            return;
        }
        try {
            executor.schedule(() -> {
                pending.decrementAndGet();
                attempt(removal, attempt);
            }, delay.toMillis(), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            pending.decrementAndGet();
            finish(removal.event(), Result.DROPPED, attempt - 1, "stopped");
        }
    }

    private void attempt(Removal removal, int attempt) {
        MobileSessionsEnded event = removal.event();
        String outcome;
        try {
            if (!event.allDevices() && signedInAgain(event)) {
                finish(event, Result.SKIPPED, attempt - 1, "signed in again");
                return;
            }
            int status = send(removal);
            if (status >= 200 && status < 300) {
                finish(event, Result.REMOVED, attempt, null);
                return;
            }
            if (!retryable(status)) {
                finish(event, Result.REJECTED, attempt, "status " + status);
                return;
            }
            outcome = "status " + status;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            finish(event, Result.FAILED, attempt, "interrupted");
            return;
        } catch (IOException | RuntimeException e) {
            outcome = e.getClass().getSimpleName();
        }

        if (attempt < properties.maxAttempts()) {
            submit(removal, attempt + 1, backoff(attempt));
        } else {
            finish(event, Result.FAILED, attempt, outcome);
        }
    }

    private boolean signedInAgain(MobileSessionsEnded event) {
        try {
            return refreshTokens.existsMobileByUserIdAndDeviceId(event.userId(), event.deviceId());
        } catch (RuntimeException e) {
            // Without an answer the registration is removed: one too many rather than one too few.
            return false;
        }
    }

    private int send(Removal removal) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(uri(removal))
                .timeout(REQUEST_TIMEOUT)
                .header("Authorization", "Bearer "
                        + JwtTokenProvider.issueInternalToken(ISSUER, SUBJECT, AUDIENCE, TOKEN_TTL_MINUTES))
                .DELETE()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private URI uri(Removal removal) {
        MobileSessionsEnded event = removal.event();
        String path = PATH.formatted(event.userId());
        if (!event.allDevices()) {
            if (!UUID_FORMAT.matcher(event.deviceId()).matches()) {
                throw new IllegalArgumentException("device id is not a UUID");
            }
            path += "/" + event.deviceId();
        }
        return URI.create(baseUrl + path + "?registeredBefore=" + removal.endedAt().toEpochMilli());
    }

    private static boolean retryable(int status) {
        return status == 408 || status == 429 || status >= 500;
    }

    private Duration backoff(int attempt) {
        long factor = 1;
        for (int i = 1; i < attempt; i++) {
            factor *= BACKOFF_FACTOR;
        }
        return Duration.ofMillis(properties.backoffMs() * factor);
    }

    private void finish(MobileSessionsEnded event, Result result, int attempts, String reason) {
        (event.allDevices() ? userCounters : deviceCounters).get(result).increment();
        if (result == Result.REJECTED || result == Result.FAILED || result == Result.DROPPED) {
            log.warn("Push registrations of user {} ({}) not removed after {} attempt(s): {}",
                    event.userId(), event.allDevices() ? "all phones" : "one phone", attempts, reason);
        }
    }

    @Override
    public void destroy() throws InterruptedException {
        executor.shutdown();
        if (!executor.awaitTermination(SHUTDOWN_WAIT.toMillis(), TimeUnit.MILLISECONDS)) {
            executor.shutdownNow();
        }
        int abandoned = pending.get();
        if (abandoned > 0) {
            log.warn("{} push registration removal(s) not done before shutdown", abandoned);
        }
        http.shutdownNow();
    }

    private static Counter counter(MeterRegistry meters, String scope, Result result) {
        return Counter.builder("auth.push.cleanup")
                .description("Removals of push registrations after mobile sessions ended, by scope and result")
                .tag("scope", scope)
                .tag("result", result.name().toLowerCase(Locale.ROOT))
                .register(meters);
    }

    private static ThreadFactory daemonThreads() {
        AtomicInteger number = new AtomicInteger();
        return runnable -> {
            Thread thread = new Thread(runnable, "push-cleanup-" + number.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }
}
