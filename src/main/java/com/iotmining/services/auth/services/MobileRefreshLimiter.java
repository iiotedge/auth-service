package com.iotmining.services.auth.services;

import com.iotmining.services.auth.configuration.MobileSessionProperties;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * Limits refreshes of the mobile app: those with a known token per session,
 * those with an unknown token per client address. The two never share a
 * budget, and neither shares one with {@code @RateLimited}.
 *
 * <p>The client address is the address of the connection. Behind a gateway
 * that is the gateway's address, so all unknown tokens share one budget
 * there. Only the canonical form of an IP address becomes part of a key;
 * anything else counts in one common bucket.</p>
 *
 * <p>Both methods count one request and return how long to wait if the limit
 * is reached, otherwise nothing. Without Redis nothing is limited. A request
 * that waits for Redis can hold a database connection, so after a failure
 * only one request in {@link #RETRY_INTERVAL} tries Redis again and the others
 * pass at once.</p>
 */
@Slf4j
@Component
public class MobileRefreshLimiter {

    private static final String KEY_PREFIX = "rate_limit:mobile_refresh:";
    private static final Duration WINDOW = Duration.ofMinutes(1);
    private static final Duration RETRY_INTERVAL = Duration.ofSeconds(10);
    private static final String OTHER_ADDRESS = "other";
    private static final Pattern IPV4 = Pattern.compile(
            "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");
    /** Hexadecimal digits, colons and dots only, so that it can never be read as a host name. */
    private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:.]{2,45}");

    private final StringRedisTemplate redis;
    private final MobileSessionProperties properties;
    private final Clock clock;
    private final Counter notLimited;
    /** Null as long as Redis works. */
    private final AtomicReference<Instant> nextRetry = new AtomicReference<>();

    public MobileRefreshLimiter(StringRedisTemplate redis, MobileSessionProperties properties, Clock clock,
                                MeterRegistry meters) {
        this.redis = redis;
        this.properties = properties;
        this.clock = clock;
        this.notLimited = Counter.builder("auth.mobile.refresh.limiter.unavailable")
                .description("Refresh requests of the mobile app that passed without a limit because Redis failed")
                .register(meters);
    }

    public Optional<Duration> acquireForSession(UUID sessionId) {
        return acquire("session:" + sessionId, properties.refreshLimitPerSession());
    }

    /** @param remoteAddress the address of the connection, as the servlet container reports it */
    public Optional<Duration> acquireForUnknownToken(String remoteAddress) {
        return acquire("unknown:" + addressBucket(remoteAddress), properties.unknownTokenLimitPerIp());
    }

    /** The canonical form of an IP address, or one common name for anything else. */
    static String addressBucket(String remoteAddress) {
        if (remoteAddress == null) {
            return OTHER_ADDRESS;
        }
        boolean ipv4 = IPV4.matcher(remoteAddress).matches();
        boolean ipv6 = remoteAddress.indexOf(':') >= 0 && IPV6.matcher(remoteAddress).matches();
        if (!ipv4 && !ipv6) {
            return OTHER_ADDRESS;
        }
        try {
            // An address literal, checked above: parsed without a name lookup.
            return InetAddress.getByName(remoteAddress).getHostAddress();
        } catch (UnknownHostException e) {
            return OTHER_ADDRESS;
        }
    }

    private Optional<Duration> acquire(String bucket, int limit) {
        if (!mayTryRedis()) {
            notLimited.increment();
            return Optional.empty();
        }
        try {
            Optional<Duration> wait = count(KEY_PREFIX + bucket, limit);
            nextRetry.set(null);
            return wait;
        } catch (DataAccessException e) {
            nextRetry.set(clock.instant().plus(RETRY_INTERVAL));
            notLimited.increment();
            log.warn("Mobile refreshes pass without a limit, Redis failed: {}", e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    private boolean mayTryRedis() {
        Instant retry = nextRetry.get();
        if (retry == null) {
            return true;
        }
        Instant now = clock.instant();
        return !now.isBefore(retry) && nextRetry.compareAndSet(retry, now.plus(RETRY_INTERVAL));
    }

    private Optional<Duration> count(String key, int limit) {
        Long requests = redis.opsForValue().increment(key);
        if (requests == null) {
            return Optional.empty();
        }
        if (requests == 1) {
            redis.expire(key, WINDOW);
        }
        if (requests <= limit) {
            return Optional.empty();
        }

        Long remainingMs = redis.getExpire(key, TimeUnit.MILLISECONDS);
        if (remainingMs == null || remainingMs < 0) {
            // The counter was left without an expiry; without this it would never reset.
            redis.expire(key, WINDOW);
            return Optional.of(WINDOW);
        }
        return Optional.of(Duration.ofMillis(remainingMs));
    }
}
