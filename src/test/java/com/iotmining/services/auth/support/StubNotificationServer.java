package com.iotmining.services.auth.support;

import com.iotmining.services.auth.util.JwtTokenProvider;
import com.sun.net.httpserver.HttpServer;
import io.jsonwebtoken.Claims;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Stands in for notification-service: records every request and answers
 * with a status that the test chooses, after an optional delay.
 */
public final class StubNotificationServer implements AutoCloseable {

    /** One request as it arrived; {@code query} is {@code null} when there was none. */
    public record Call(String method, String path, String query, String authorization, long receivedAtNanos) {

        /** The claims of the bearer token, checked with the shared key. */
        public Claims claims() {
            assertThat(authorization).startsWith("Bearer ");
            return JwtTokenProvider.extractAllClaims(authorization.substring("Bearer ".length()));
        }
    }

    private final HttpServer server;
    private final ExecutorService threads = Executors.newCachedThreadPool();
    private final List<Call> calls = new CopyOnWriteArrayList<>();
    private final Queue<Integer> nextStatuses = new ConcurrentLinkedQueue<>();
    private volatile int status = 204;
    private volatile Duration delay = Duration.ZERO;

    private StubNotificationServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                calls.add(new Call(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                        exchange.getRequestURI().getRawQuery(),
                        exchange.getRequestHeaders().getFirst("Authorization"), System.nanoTime()));
                Integer next = nextStatuses.poll();
                sleep(delay);
                exchange.sendResponseHeaders(next != null ? next : status, -1);
            }
        });
        server.setExecutor(threads);
        server.start();
    }

    public static StubNotificationServer start() {
        try {
            return new StubNotificationServer();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** Answers every following request with this status. */
    public void answer(int newStatus) {
        status = newStatus;
    }

    /** Answers the next requests with these statuses, one each, then as set by {@link #answer}. */
    public void answerInTurn(int... statuses) {
        for (int next : statuses) {
            nextStatuses.add(next);
        }
    }

    /** Waits this long before every following answer. */
    public void delay(Duration newDelay) {
        delay = newDelay;
    }

    /** Back to {@code 204} at once, and forgets the requests so far. */
    public void reset() {
        status = 204;
        delay = Duration.ZERO;
        nextStatuses.clear();
        calls.clear();
    }

    public List<Call> calls() {
        return List.copyOf(calls);
    }

    /** Waits until this many requests have arrived and returns them; fails after a few seconds. */
    public List<Call> awaitCalls(int count) {
        await(() -> calls.size() >= count, Duration.ofSeconds(10));
        return calls();
    }

    /** Waits until the condition holds; fails after the timeout. */
    public static void await(BooleanSupplier condition, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (!condition.getAsBoolean()) {
            assertThat(System.nanoTime()).as("condition reached in time").isLessThan(deadline);
            sleep(Duration.ofMillis(10));
        }
    }

    /** Asserts that no request arrives within the time. */
    public void assertNoCallsWithin(Duration time) {
        sleep(time);
        assertThat(calls).isEmpty();
    }

    public static List<String> paths(Collection<Call> calls) {
        return calls.stream().map(Call::path).toList();
    }

    @Override
    public void close() {
        server.stop(0);
        threads.shutdownNow();
        try {
            threads.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void sleep(Duration time) {
        if (time.isZero()) {
            return;
        }
        try {
            Thread.sleep(time.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
