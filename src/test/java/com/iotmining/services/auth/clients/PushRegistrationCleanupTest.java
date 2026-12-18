package com.iotmining.services.auth.clients;

import com.iotmining.services.auth.configuration.PushCleanupProperties;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.services.MobileSessionsEnded;
import com.iotmining.services.auth.support.MutableClock;
import com.iotmining.services.auth.support.StubNotificationServer;
import com.iotmining.services.auth.support.StubNotificationServer.Call;
import com.iotmining.services.auth.support.TestDataFactory;
import io.jsonwebtoken.Claims;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static com.iotmining.services.auth.support.StubNotificationServer.await;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("Removal of push registrations")
class PushRegistrationCleanupTest {

    private static final int ATTEMPTS = 3;
    private static final long BACKOFF_MS = 40;
    private static final String INSTALLATIONS = "/api/notifications/internal/push/users/%s/installations";
    private static final Instant ENDED_AT = Instant.parse("2026-12-18T09:30:15.123Z");

    private final StubNotificationServer notification = StubNotificationServer.start();
    private final RefreshTokenRepository refreshTokens = mock();
    private final MeterRegistry meters = new SimpleMeterRegistry();
    private final ReadCountingClock clock = new ReadCountingClock(ENDED_AT);
    private final List<PushRegistrationCleanup> started = new ArrayList<>();
    private final UUID userId = UUID.randomUUID();
    private final String phone = UUID.randomUUID().toString();

    @BeforeEach
    void setUp() {
        TestDataFactory.initJwtProvider();
    }

    @AfterEach
    void tearDown() throws Exception {
        for (PushRegistrationCleanup cleanup : started) {
            cleanup.destroy();
        }
        notification.close();
    }

    @Test
    @DisplayName("removes the registration of one phone")
    void onePhone() {
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        awaitCount("device", "removed", 1);
        Call call = single(notification.calls());
        assertThat(call.method()).isEqualTo("DELETE");
        assertThat(call.path()).isEqualTo(INSTALLATIONS.formatted(userId) + "/" + phone);
        assertThat(call.query()).isEqualTo(registeredBefore(ENDED_AT));
        verify(refreshTokens).existsMobileByUserIdAndDeviceId(userId, phone);
    }

    @Test
    @DisplayName("removes the registrations of all phones of the user, also when one has signed in again")
    void allPhones() {
        when(refreshTokens.existsMobileByUserIdAndDeviceId(any(), any())).thenReturn(true);
        PushRegistrationCleanup cleanup = cleanup(notification.url() + "/");

        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));

        awaitCount("user", "removed", 1);
        Call call = single(notification.calls());
        assertThat(call.path()).isEqualTo(INSTALLATIONS.formatted(userId));
        assertThat(call.query()).isEqualTo(registeredBefore(ENDED_AT));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @DisplayName("names the instant of the hand-over as registeredBefore, taken once and kept for every retry")
    void registeredBeforeKeptForRetries(boolean allPhones) {
        notification.answerInTurn(503, 500);
        PushRegistrationCleanup cleanup = cleanup(notification.url());
        MobileSessionsEnded event = allPhones
                ? MobileSessionsEnded.onAllDevices(userId)
                : MobileSessionsEnded.onDevice(userId, phone);

        cleanup.onSessionsEnded(event);
        int readsAtHandOver = clock.reads();
        clock.advance(Duration.ofHours(1));

        awaitCount(allPhones ? "user" : "device", "removed", 1);
        assertThat(readsAtHandOver).isEqualTo(1);
        assertThat(clock.reads()).isEqualTo(1);
        assertThat(notification.calls()).hasSize(3)
                .extracting(Call::query)
                .containsOnly(registeredBefore(ENDED_AT));
    }

    @Test
    @DisplayName("names the instant of the hand-over also when the removal has to wait for its turn")
    void registeredBeforeWhileWaiting() {
        notification.delay(Duration.ofMillis(500));
        PushRegistrationCleanup cleanup = cleanup(notification.url());
        // Both threads busy with the first two, so the third waits.
        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, UUID.randomUUID().toString()));
        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, UUID.randomUUID().toString()));
        notification.awaitCalls(2);
        clock.advance(Duration.ofSeconds(1));

        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));
        clock.advance(Duration.ofHours(1));

        Call waited = notification.awaitCalls(3).get(2);
        assertThat(waited.path()).isEqualTo(INSTALLATIONS.formatted(userId));
        assertThat(waited.query()).isEqualTo(registeredBefore(ENDED_AT.plusSeconds(1)));
    }

    @Test
    @DisplayName("gives every hand-over its own instant")
    void registeredBeforePerHandOver() {
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));
        notification.awaitCalls(1);
        clock.advance(Duration.ofMillis(1500));
        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));

        assertThat(notification.awaitCalls(2)).extracting(Call::query).containsExactlyInAnyOrder(
                registeredBefore(ENDED_AT), registeredBefore(ENDED_AT.plusMillis(1500)));
    }

    @Test
    @DisplayName("sends an internal token for notification-service that is valid for five minutes")
    void internalToken() {
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        Claims claims = notification.awaitCalls(1).get(0).claims();
        assertThat(claims.get("scope")).isEqualTo("internal");
        assertThat(audiences(claims)).containsExactly("notification-service");
        assertThat(claims.getIssuer()).isEqualTo("auth-service");
        assertThat(claims.getExpiration().getTime() - claims.getIssuedAt().getTime())
                .isEqualTo(Duration.ofMinutes(5).toMillis());
        assertThat(claims.toString()).doesNotContain(phone);
    }

    @Test
    @DisplayName("tries again after a failed attempt, with growing pauses")
    void retries() {
        notification.answerInTurn(503, 500);
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        awaitCount("device", "removed", 1);
        List<Call> calls = notification.calls();
        assertThat(calls).hasSize(3);
        long firstPause = calls.get(1).receivedAtNanos() - calls.get(0).receivedAtNanos();
        long secondPause = calls.get(2).receivedAtNanos() - calls.get(1).receivedAtNanos();
        assertThat(Duration.ofNanos(firstPause)).isGreaterThanOrEqualTo(Duration.ofMillis(BACKOFF_MS));
        assertThat(Duration.ofNanos(secondPause)).isGreaterThanOrEqualTo(Duration.ofMillis(4 * BACKOFF_MS));
        assertThat(count("device", "failed")).isZero();
    }

    @ParameterizedTest
    @ValueSource(ints = {500, 503, 408, 429})
    @DisplayName("gives up after the last attempt, logs the user and counts the failure")
    void givesUp(int status) {
        notification.answer(status);
        List<String> log = new CopyOnWriteArrayList<>();
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        withLog(log, () -> {
            cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));
            awaitCount("user", "failed", 1);
        });

        assertThat(notification.calls()).hasSize(ATTEMPTS);
        assertThat(log).singleElement().asString()
                .contains(userId.toString()).contains("3 attempt(s)").contains("status " + status);
        String token = notification.calls().get(0).authorization().substring("Bearer ".length());
        assertThat(String.join("\n", log)).doesNotContain(token);
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 403, 404})
    @DisplayName("does not repeat a request that notification-service refuses")
    void refused(int status) {
        notification.answer(status);
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        awaitCount("device", "rejected", 1);
        assertThat(notification.calls()).hasSize(1);
    }

    @Test
    @DisplayName("tries again when notification-service cannot be reached")
    void unreachable() {
        StubNotificationServer stopped = StubNotificationServer.start();
        String url = stopped.url();
        stopped.close();
        PushRegistrationCleanup cleanup = cleanup(url);

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        awaitCount("device", "failed", 1);
        assertThat(count("device", "removed")).isZero();
    }

    @Test
    @DisplayName("treats an answer that takes longer than two seconds as failed")
    void slowAnswer() {
        notification.delay(Duration.ofSeconds(4));
        PushRegistrationCleanup cleanup = new PushRegistrationCleanup(notification.url(),
                new PushCleanupProperties(true, 1, BACKOFF_MS), refreshTokens, clock, meters, 100);
        started.add(cleanup);

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        await(() -> count("device", "failed") == 1, Duration.ofSeconds(5));
        assertThat(notification.calls()).hasSize(1);
    }

    @Test
    @DisplayName("hands the work over at once, also while notification-service does not answer")
    void neverWaits() {
        notification.delay(Duration.ofSeconds(1));
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        long start = System.nanoTime();
        for (int i = 0; i < 20; i++) {
            cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));
        }

        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(200));
    }

    @Test
    @DisplayName("leaves the registration of a phone that has signed in to the user again")
    void signedInAgain() {
        notification.answerInTurn(503);
        when(refreshTokens.existsMobileByUserIdAndDeviceId(userId, phone)).thenReturn(false, true);
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        awaitCount("device", "skipped", 1);
        assertThat(notification.calls()).hasSize(1);
    }

    @Test
    @DisplayName("removes the registration when it cannot tell whether the phone signed in again")
    void sessionCheckFails() {
        when(refreshTokens.existsMobileByUserIdAndDeviceId(userId, phone))
                .thenThrow(new IllegalStateException("no database"));
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        awaitCount("device", "removed", 1);
    }

    @Test
    @DisplayName("sends nothing when switched off")
    void switchedOff() {
        PushRegistrationCleanup cleanup = new PushRegistrationCleanup(notification.url(),
                new PushCleanupProperties(false, ATTEMPTS, BACKOFF_MS), refreshTokens, clock, meters, 100);
        started.add(cleanup);

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));
        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));

        notification.assertNoCallsWithin(Duration.ofMillis(300));
        verify(refreshTokens, never()).existsMobileByUserIdAndDeviceId(any(), any());
    }

    @Test
    @DisplayName("drops removals beyond the limit of waiting ones and counts them")
    void tooManyWaiting() {
        notification.delay(Duration.ofMillis(500));
        PushRegistrationCleanup cleanup = new PushRegistrationCleanup(notification.url(),
                new PushCleanupProperties(true, ATTEMPTS, BACKOFF_MS), refreshTokens, clock, meters, 1);
        started.add(cleanup);

        // Both threads busy with the first two, so the third waits and the fourth is one too many.
        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));
        notification.awaitCalls(1);
        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));
        notification.awaitCalls(2);
        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, UUID.randomUUID().toString()));
        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, UUID.randomUUID().toString()));

        awaitCount("device", "removed", 2);
        awaitCount("user", "removed", 1);
        assertThat(count("device", "dropped")).isEqualTo(1);
    }

    @Test
    @DisplayName("neither throws nor sends after the service has stopped")
    void afterShutdown() throws Exception {
        PushRegistrationCleanup cleanup = cleanup(notification.url());
        cleanup.destroy();

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, phone));

        assertThat(count("device", "dropped")).isEqualTo(1);
        notification.assertNoCallsWithin(Duration.ofMillis(200));
    }

    @Test
    @DisplayName("never throws to the caller, also when something unexpected fails")
    void unexpectedFailure() {
        PushCleanupProperties failing = mock();
        when(failing.enabled()).thenThrow(new UnsupportedOperationException("unexpected"));
        PushRegistrationCleanup cleanup = new PushRegistrationCleanup(notification.url(), failing, refreshTokens,
                clock, meters, 100);
        started.add(cleanup);

        cleanup.onSessionsEnded(MobileSessionsEnded.onAllDevices(userId));

        assertThat(count("user", "dropped")).isEqualTo(1);
        notification.assertNoCallsWithin(Duration.ofMillis(200));
    }

    @Test
    @DisplayName("never builds a path from a device id that is not a UUID")
    void deviceIdNotAUuid() {
        PushRegistrationCleanup cleanup = cleanup(notification.url());

        cleanup.onSessionsEnded(MobileSessionsEnded.onDevice(userId, "../../other"));

        awaitCount("device", "failed", 1);
        assertThat(notification.calls()).isEmpty();
    }

    // ------------------------------------------------------------------ helpers

    private PushRegistrationCleanup cleanup(String url) {
        PushRegistrationCleanup cleanup = new PushRegistrationCleanup(url,
                new PushCleanupProperties(true, ATTEMPTS, BACKOFF_MS), refreshTokens, clock, meters, 100);
        started.add(cleanup);
        return cleanup;
    }

    private double count(String scope, String result) {
        return meters.get("auth.push.cleanup").tag("scope", scope).tag("result", result).counter().count();
    }

    private void awaitCount(String scope, String result, int expected) {
        await(() -> count(scope, result) >= expected, Duration.ofSeconds(10));
        assertThat(count(scope, result)).isEqualTo(expected);
    }

    private static String registeredBefore(Instant instant) {
        return "registeredBefore=" + instant.toEpochMilli();
    }

    private static Call single(List<Call> calls) {
        assertThat(calls).hasSize(1);
        return calls.get(0);
    }

    private static List<Object> audiences(Claims claims) {
        Object audience = claims.get("aud");
        return audience instanceof Collection<?> values ? new ArrayList<>(values) : List.of(audience);
    }

    /** A clock that only moves when the test tells it to, and counts how often it is read. */
    private static final class ReadCountingClock extends MutableClock {
        private final AtomicInteger reads = new AtomicInteger();

        ReadCountingClock(Instant start) {
            super(start);
        }

        @Override
        public Instant instant() {
            reads.incrementAndGet();
            return super.instant();
        }

        int reads() {
            return reads.get();
        }
    }

    private static void withLog(List<String> messages, Runnable action) {
        Logger logger = (Logger) LogManager.getLogger(PushRegistrationCleanup.class);
        AbstractAppender appender = new AbstractAppender("push-cleanup-test", null, null, true,
                Property.EMPTY_ARRAY) {
            @Override
            public void append(LogEvent event) {
                messages.add(event.getMessage().getFormattedMessage());
            }
        };
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.removeAppender(appender);
        }
    }
}
