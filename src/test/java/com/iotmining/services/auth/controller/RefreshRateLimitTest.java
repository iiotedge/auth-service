package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.aspect.RateLimitAspect;
import com.iotmining.services.auth.configuration.MobileSessionProperties;
import com.iotmining.services.auth.exceptions.GlobalExceptionHandler;
import com.iotmining.services.auth.services.MobileRefreshLimiter;
import com.iotmining.services.auth.services.MobileSessionService;
import com.iotmining.services.auth.services.MobileSessionService.RefreshOutcome;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.support.MutableClock;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.EnableAspectJAutoProxy;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.ZSetOperations;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Which requests count against which limit. Redis is a map that forgets
 * nothing until told to. The sessions answer every known token as if it
 * would get a successor: {@code 429} over the limit, otherwise {@code 401}.
 */
@SpringJUnitConfig
@DisplayName("Rate limits of /refresh and /login")
class RefreshRateLimitTest {

    private static final int PER_SESSION = 3;
    private static final int UNKNOWN_PER_IP = 5;
    private static final String KNOWN = "known-token";

    @Configuration
    @EnableAspectJAutoProxy
    @Import({RateLimitAspect.class, AuthenticationController.class, MobileAuthHandler.class,
            MobileRefreshLimiter.class})
    static class Config {
        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        MobileSessionProperties mobileSessionProperties() {
            return new MobileSessionProperties(1, 1, 1, PER_SESSION, UNKNOWN_PER_IP);
        }

        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.now());
        }

        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }
    }

    @MockitoBean private StringRedisTemplate redis;
    @MockitoBean private UserService userService;
    @MockitoBean private RefreshTokenService refreshTokenService;
    @MockitoBean private MobileSessionService mobileSessions;

    @Autowired private AuthenticationController controller;
    @Autowired private MutableClock clock;
    @Autowired private MeterRegistry meters;

    private final Map<String, Long> counters = new HashMap<>();
    private final Map<String, Duration> expiries = new HashMap<>();
    private final ZSetOperations<String, String> sharedLimit = mock();
    private final ValueOperations<String, String> values = mock();
    private final String phone = UUID.randomUUID().toString();
    private final UUID session = UUID.randomUUID();
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        when(redis.opsForZSet()).thenReturn(sharedLimit);
        when(redis.opsForValue()).thenReturn(values);
        redisCounts();
        when(redis.expire(anyString(), any(Duration.class))).thenAnswer(call -> {
            expiries.put(call.getArgument(0), call.getArgument(1));
            return true;
        });
        when(redis.getExpire(anyString(), eq(TimeUnit.MILLISECONDS))).thenAnswer(call -> {
            Duration expiry = expiries.get(call.<String>getArgument(0));
            return expiry == null ? -1L : expiry.toMillis();
        });
        when(mobileSessions.findSessionId(KNOWN)).thenReturn(Optional.of(session));
        when(mobileSessions.refresh(anyString(), anyString(), any())).thenAnswer(call ->
                call.<Optional<Duration>>getArgument(2)
                        .<RefreshOutcome>map(RefreshOutcome.Limited::new)
                        .orElseGet(RefreshOutcome.Rejected::new));
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Test
    @DisplayName("a session that reaches its limit does not block another one behind the same address")
    void perSession() throws Exception {
        UUID otherSession = UUID.randomUUID();
        when(mobileSessions.findSessionId("other-token")).thenReturn(Optional.of(otherSession));
        for (int i = 0; i < PER_SESSION; i++) {
            assertThat(status(mobileRefresh(KNOWN))).isEqualTo(401);
        }
        for (int i = 0; i < 2 * UNKNOWN_PER_IP; i++) {
            assertThat(status(mobileRefresh(KNOWN))).isEqualTo(429);
        }

        assertThat(status(mobileRefresh("other-token"))).isEqualTo(401);
        assertThat(status(mobileRefresh("unknown-token"))).isEqualTo(401);
        verify(mobileSessions, times(PER_SESSION)).refresh(KNOWN, phone, Optional.empty());
        verify(mobileSessions, times(2 * UNKNOWN_PER_IP)).refresh(eq(KNOWN), eq(phone), argThat(Optional::isPresent));
    }

    @Test
    @DisplayName("a request over the session limit still reaches the session, which can end it at once")
    void overLimitReachesSession() throws Exception {
        when(mobileSessions.refresh(eq(KNOWN), anyString(), any())).thenReturn(new RefreshOutcome.Rejected());
        for (int i = 0; i < PER_SESSION; i++) {
            assertThat(status(mobileRefresh(KNOWN))).isEqualTo(401);
        }

        var overLimit = mockMvc.perform(mobileRefresh(KNOWN)).andReturn().getResponse();

        assertThat(overLimit.getStatus()).isEqualTo(401);
        assertThat(overLimit.getHeader("Retry-After")).isNull();
        verify(mobileSessions).refresh(KNOWN, phone, Optional.of(Duration.ofMinutes(1)));
    }

    @Test
    @DisplayName("a session has one limit for all its tokens and addresses")
    void allTokensOfASession() throws Exception {
        when(mobileSessions.findSessionId("next-token")).thenReturn(Optional.of(session));
        for (int i = 0; i < PER_SESSION; i++) {
            assertThat(status(mobileRefresh(KNOWN).header("X-Forwarded-For", "198.51.100." + i))).isEqualTo(401);
        }

        assertThat(status(mobileRefresh("next-token"))).isEqualTo(429);
    }

    @Test
    @DisplayName("sessions have no common limit for their address")
    void manySessions() throws Exception {
        for (int i = 0; i < 4 * UNKNOWN_PER_IP; i++) {
            when(mobileSessions.findSessionId("token-" + i)).thenReturn(Optional.of(UUID.randomUUID()));
            assertThat(status(mobileRefresh("token-" + i))).isEqualTo(401);
        }
    }

    @Test
    @DisplayName("unknown tokens are limited per connection address and do not count for the session on the same device")
    void unknownTokens() throws Exception {
        for (int i = 0; i < UNKNOWN_PER_IP; i++) {
            assertThat(status(mobileRefresh("unknown-" + i))).isEqualTo(401);
        }

        assertThat(status(mobileRefresh("unknown"))).isEqualTo(429);
        assertThat(status(from("198.51.100.9", mobileRefresh("unknown")))).isEqualTo(401);
        assertThat(counters).containsOnlyKeys(
                "rate_limit:mobile_refresh:unknown:127.0.0.1", "rate_limit:mobile_refresh:unknown:198.51.100.9");
        for (int i = 0; i < PER_SESSION; i++) {
            assertThat(status(mobileRefresh(KNOWN))).isEqualTo(401);
        }
    }

    @Test
    @DisplayName("forwarding headers neither choose the bucket of an unknown token nor become part of a key")
    void forwardingHeaders() throws Exception {
        for (int i = 0; i < UNKNOWN_PER_IP; i++) {
            assertThat(status(mobileRefresh("unknown-" + i)
                    .header("X-Forwarded-For", "198.51.100." + i)
                    .header("X-Real-IP", "198.51.100." + i)
                    .header("Forwarded", "for=198.51.100." + i))).isEqualTo(401);
        }

        assertThat(status(mobileRefresh("unknown").header("X-Forwarded-For", "x".repeat(8000)))).isEqualTo(429);
        assertThat(counters).containsOnlyKeys("rate_limit:mobile_refresh:unknown:127.0.0.1");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "203.0.113.7              | 203.0.113.7",
            "2001:DB8::1              | 2001:db8:0:0:0:0:0:1",
            "0:0:0:0:0:0:0:1          | 0:0:0:0:0:0:0:1",
            "::ffff:203.0.113.7       | 203.0.113.7",
            "203.0.113.7, 198.51.100.1| other",
            "999.0.0.1                | other",
            "01.2.3.4                 | other",
            "1.2.3                    | other",
            "localhost                | other",
            "example.com              | other",
            "[2001:db8::1]            | other",
            "fe80::1%eth0             | other",
            ":::                      | other",
            "''                       | other"})
    @DisplayName("an unknown token counts for the canonical connection address, anything else for one common bucket")
    void addressBuckets(String remoteAddress, String bucket) throws Exception {
        status(from(remoteAddress, mobileRefresh("unknown")));

        assertThat(counters).containsOnlyKeys("rate_limit:mobile_refresh:unknown:" + bucket);
    }

    @Test
    @DisplayName("every counter expires after a minute, also one that lost its expiry")
    void expiry() throws Exception {
        String key = "rate_limit:mobile_refresh:session:" + session;
        status(mobileRefresh(KNOWN));
        assertThat(counters).containsOnlyKeys(key);
        assertThat(expiries).containsExactly(Map.entry(key, Duration.ofMinutes(1)));

        expiries.clear();
        for (int i = 1; i < PER_SESSION; i++) {
            status(mobileRefresh(KNOWN));
        }
        assertThat(expiries).isEmpty();

        var limited = mockMvc.perform(mobileRefresh(KNOWN)).andReturn().getResponse();
        assertThat(limited.getStatus()).isEqualTo(429);
        assertThat(limited.getHeader("Retry-After")).isEqualTo("60");
        assertThat(expiries).containsExactly(Map.entry(key, Duration.ofMinutes(1)));
    }

    @Test
    @DisplayName("requests pass and are counted when Redis cannot be reached; one in ten seconds tries again")
    void withoutRedis() throws Exception {
        double before = notLimited();
        doThrow(new RedisConnectionFailureException("no connection")).when(values).increment(anyString());

        for (int i = 0; i < 2 * UNKNOWN_PER_IP; i++) {
            assertThat(status(mobileRefresh(KNOWN))).isEqualTo(401);
            assertThat(status(mobileRefresh("unknown"))).isEqualTo(401);
        }
        verify(mobileSessions, times(2 * UNKNOWN_PER_IP)).refresh(KNOWN, phone, Optional.empty());
        assertThat(notLimited() - before).isEqualTo(4 * UNKNOWN_PER_IP);
        verify(values, times(1)).increment(anyString());

        clock.advance(Duration.ofSeconds(10));
        status(mobileRefresh(KNOWN));
        status(mobileRefresh(KNOWN));
        verify(values, times(2)).increment(anyString());

        redisCounts();
        status(mobileRefresh(KNOWN));
        assertThat(counters).isEmpty();
        clock.advance(Duration.ofSeconds(10));
        for (int i = 0; i < PER_SESSION; i++) {
            assertThat(status(mobileRefresh(KNOWN))).isEqualTo(401);
        }
        assertThat(status(mobileRefresh(KNOWN))).isEqualTo(429);
    }

    @Test
    @DisplayName("the limit shared by login and the other endpoints does not apply to refresh")
    void sharedLimitReached() throws Exception {
        when(sharedLimit.count(anyString(), anyDouble(), anyDouble())).thenReturn(1000L);

        assertThat(status(mobileRefresh(KNOWN))).isEqualTo(401);
        assertThat(status(post("/api/v1/auth/refresh").cookie(new Cookie("refresh_token", "unknown")))).isEqualTo(200);
        assertThat(status(login())).isEqualTo(429);
        assertThat(status(login().header("X-Client", "mobile").header("X-Device-Id", phone))).isEqualTo(429);
    }

    @Test
    @DisplayName("browser refreshes are not counted")
    void browser() throws Exception {
        for (int i = 0; i < 2 * UNKNOWN_PER_IP; i++) {
            assertThat(status(post("/api/v1/auth/refresh").cookie(new Cookie("refresh_token", "unknown"))))
                    .isEqualTo(200);
        }
        assertThat(counters).isEmpty();
    }

    private void redisCounts() {
        doAnswer(call -> counters.merge(call.getArgument(0), 1L, Long::sum)).when(values).increment(anyString());
    }

    private double notLimited() {
        return meters.get("auth.mobile.refresh.limiter.unavailable").counter().count();
    }

    private int status(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse().getStatus();
    }

    private static MockHttpServletRequestBuilder from(String remoteAddress, MockHttpServletRequestBuilder request) {
        return request.with(servletRequest -> {
            servletRequest.setRemoteAddr(remoteAddress);
            return servletRequest;
        });
    }

    private MockHttpServletRequestBuilder mobileRefresh(String token) {
        return post("/api/v1/auth/refresh").header("X-Client", "mobile").header("X-Device-Id", phone)
                .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"" + token + "\"}");
    }

    private static MockHttpServletRequestBuilder login() {
        return post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"john.doe\",\"password\":\"Str0ng@Pass\"}");
    }
}
