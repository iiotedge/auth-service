package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.aspect.RateLimitAspect;
import com.iotmining.services.auth.exceptions.GlobalExceptionHandler;
import com.iotmining.services.auth.services.MobileRefreshLimiter;
import com.iotmining.services.auth.services.MobileSessionService;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.support.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.EnableAspectJAutoProxy;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.DefaultTypedTuple;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ZSetOperations;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Answers to login, MFA verification, refresh and logout that are not built
 * by {@link MobileAuthHandler}: the shared login limit ({@code @RateLimited}),
 * request validation and unexpected errors, all answered by
 * {@link GlobalExceptionHandler}. In mobile mode every one of them is JSON
 * {@code {statusCode, message}} with {@code Cache-Control: no-store}; browsers
 * get exactly what they got before, plus {@code Retry-After} on the 429.
 */
@SpringJUnitConfig
@DisplayName("Error answers in mobile mode")
class MobileErrorResponsesTest {

    private static final int MAX_REQUESTS = 5;
    private static final String TOO_MANY =
            "{\"statusCode\":429,\"message\":\"Too many requests. Please try again later.\"}";
    private static final String UNEXPECTED =
            "{\"statusCode\":500,\"message\":\"Something went wrong. Please try again later.\"}";
    private static final String WEB_TOO_MANY = "Rate limit exceeded, please try again later";
    private static final String WEB_INVALID_LOGIN =
            "{\"password\":\"Password is mandatory\",\"error\":\"Validation Failed\","
                    + "\"statusCode\":400,\"username\":\"Username is mandatory\"}";
    private static final String WEB_UNEXPECTED = "{\"error\":\"Internal Server Error\","
            + "\"message\":\"Something went wrong. Please try again later.\",\"statusCode\":500}";

    @Configuration
    @EnableAspectJAutoProxy
    @Import({RateLimitAspect.class, AuthenticationController.class, MobileAuthHandler.class})
    static class Config {
        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.parse("2026-12-18T10:00:00Z"));
        }
    }

    @MockitoBean private StringRedisTemplate redis;
    @MockitoBean private UserService userService;
    @MockitoBean private RefreshTokenService refreshTokenService;
    @MockitoBean private MobileSessionService mobileSessions;
    @MockitoBean private MobileRefreshLimiter refreshLimiter;

    @Autowired private AuthenticationController controller;
    @Autowired private MutableClock clock;

    private final ZSetOperations<String, String> sharedLimit = mock();
    private final String phone = UUID.randomUUID().toString();
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        when(redis.opsForZSet()).thenReturn(sharedLimit);
        when(sharedLimit.count(anyString(), anyDouble(), anyDouble())).thenReturn(0L);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Nested
    @DisplayName("over the shared login limit")
    class OverLimit {

        @BeforeEach
        void limitReached() {
            when(sharedLimit.count(anyString(), anyDouble(), anyDouble())).thenReturn((long) MAX_REQUESTS);
        }

        @Test
        @DisplayName("mobile login: 429 JSON, no-store, Retry-After until the oldest counted request leaves the window")
        void mobileLogin() throws Exception {
            oldestCountedRequest(Duration.ofSeconds(15));

            MockHttpServletResponse response = perform(mobile(login()));

            assertMobile(response, 429, TOO_MANY);
            assertThat(response.getHeader("Retry-After")).isEqualTo("45");
        }

        @Test
        @DisplayName("mobile MFA verification: the same answer")
        void mobileMfa() throws Exception {
            oldestCountedRequest(Duration.ofMillis(59_001));

            MockHttpServletResponse response = perform(mobile(verifyMfa()));

            assertMobile(response, 429, TOO_MANY);
            assertThat(response.getHeader("Retry-After")).isEqualTo("1");
        }

        @Test
        @DisplayName("waits the whole window when the oldest request cannot be read")
        void unknownOldest() throws Exception {
            MockHttpServletResponse response = perform(mobile(login()));

            assertMobile(response, 429, TOO_MANY);
            assertThat(response.getHeader("Retry-After")).isEqualTo("60");
        }

        @Test
        @DisplayName("browser login: the same text as before, plus Retry-After")
        void browserLogin() throws Exception {
            oldestCountedRequest(Duration.ofSeconds(15));

            MockHttpServletResponse response = perform(login());

            assertThat(response.getStatus()).isEqualTo(429);
            assertThat(response.getContentAsString()).isEqualTo(WEB_TOO_MANY);
            assertThat(response.getContentType()).isEqualTo("text/plain;charset=ISO-8859-1");
            assertThat(response.getHeader("Cache-Control")).isNull();
            assertThat(response.getHeader("Retry-After")).isEqualTo("45");
        }

        @Test
        @DisplayName("X-Client: mobile on another endpoint is not mobile mode")
        void otherEndpoint() throws Exception {
            MockHttpServletResponse response = perform(mobile(post("/api/v1/auth/password-reset/init")
                    .contentType(MediaType.APPLICATION_JSON).content("{\"identifier\":\"john.doe@example.com\"}")));

            assertThat(response.getStatus()).isEqualTo(429);
            assertThat(response.getContentAsString()).isEqualTo(WEB_TOO_MANY);
            assertThat(response.getHeader("Cache-Control")).isNull();
        }

        private void oldestCountedRequest(Duration age) {
            double score = clock.instant().minus(age).toEpochMilli();
            when(sharedLimit.rangeWithScores(anyString(), eq(0L), eq(0L)))
                    .thenReturn(Set.of(new DefaultTypedTuple<>("request", score)));
        }
    }

    @Nested
    @DisplayName("invalid requests")
    class Invalid {

        @Test
        @DisplayName("mobile login without username and password: 400 JSON naming both fields, no-store")
        void mobileLogin() throws Exception {
            MockHttpServletResponse response = perform(mobile(json(post("/api/v1/auth/login"), "{}")));

            assertMobile(response, 400, "{\"statusCode\":400,"
                    + "\"message\":\"password: Password is mandatory; username: Username is mandatory\"}");
        }

        @Test
        @DisplayName("mobile MFA verification without its fields: 400 JSON naming both fields, no-store")
        void mobileMfa() throws Exception {
            MockHttpServletResponse response = perform(mobile(json(post("/api/v1/auth/mfa/verify"), "{}")));

            assertMobile(response, 400, null);
            assertThat(response.getContentAsString()).startsWith("{\"statusCode\":400,\"message\":\"identifier: ")
                    .contains("; otp: ");
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "{", "[]", "not json"})
        @DisplayName("mobile login with a body that is not a JSON object: 400 JSON, no-store")
        void mobileUnreadable(String body) throws Exception {
            MockHttpServletResponse response = perform(mobile(json(post("/api/v1/auth/login"), body)));

            assertMobile(response, 400,
                    "{\"statusCode\":400,\"message\":\"Request body is missing or not valid JSON.\"}");
        }

        @Test
        @DisplayName("mobile login that is not JSON: 415 JSON, no-store")
        void mobileNotJson() throws Exception {
            MockHttpServletResponse response = perform(mobile(post("/api/v1/auth/login")
                    .contentType(MediaType.TEXT_PLAIN).content("username=john.doe")));

            assertMobile(response, 415, "{\"statusCode\":415,\"message\":\"Unsupported Media Type\"}");
        }

        @Test
        @DisplayName("mobile GET of login: 405 JSON, no-store")
        void mobileWrongMethod() throws Exception {
            MockHttpServletResponse response = perform(mobile(get("/api/v1/auth/login")));

            assertMobile(response, 405, "{\"statusCode\":405,\"message\":\"Method Not Allowed\"}");
        }

        @Test
        @DisplayName("browser login without username and password: unchanged")
        void browserLogin() throws Exception {
            MockHttpServletResponse response = perform(json(post("/api/v1/auth/login"), "{}"));

            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(response.getHeaderNames()).containsExactly("Content-Type");
            assertThat(response.getContentType()).isEqualTo("application/json");
            assertThat(response.getContentAsString()).isEqualTo(WEB_INVALID_LOGIN);
        }

        @Test
        @DisplayName("browser login with a body that is not JSON: unchanged")
        void browserUnreadable() throws Exception {
            MockHttpServletResponse response = perform(json(post("/api/v1/auth/login"), "{"));

            assertThat(response.getStatus()).isEqualTo(500);
            assertThat(response.getHeaderNames()).containsExactly("Content-Type");
            assertThat(response.getContentAsString()).isEqualTo(WEB_UNEXPECTED);
        }

        @Test
        @DisplayName("X-Client: mobile on another endpoint is not mobile mode")
        void otherEndpoint() throws Exception {
            MockHttpServletResponse response = perform(mobile(json(post("/api/v1/auth/password-reset/init"), "{}")));

            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(response.getHeader("Cache-Control")).isNull();
            assertThat(response.getContentAsString()).contains("\"error\":\"Validation Failed\"");
        }
    }

    @Nested
    @DisplayName("unexpected errors")
    class Unexpected {

        @Test
        @DisplayName("mobile login: 500 JSON, no-store")
        void mobileLogin() throws Exception {
            when(userService.login(any(), any())).thenThrow(new IllegalStateException("database down"));

            assertMobile(perform(mobile(login())), 500, UNEXPECTED);
        }

        @Test
        @DisplayName("mobile MFA verification: 500 JSON, no-store")
        void mobileMfa() throws Exception {
            when(userService.completeMfaLogin(any(), any())).thenThrow(new IllegalStateException("database down"));

            assertMobile(perform(mobile(verifyMfa())), 500, UNEXPECTED);
        }

        @Test
        @DisplayName("mobile refresh: 500 JSON, no-store")
        void mobileRefresh() throws Exception {
            when(mobileSessions.findSessionId(anyString())).thenThrow(new IllegalStateException("database down"));

            assertMobile(perform(mobile(json(post("/api/v1/auth/refresh"), "{\"refreshToken\":\"token\"}"))),
                    500, UNEXPECTED);
        }

        @Test
        @DisplayName("mobile logout: 500 JSON, no-store")
        void mobileLogout() throws Exception {
            doThrow(new IllegalStateException("database down")).when(mobileSessions).close(anyString());

            assertMobile(perform(mobile(json(post("/api/v1/auth/logout"), "{\"refreshToken\":\"token\"}"))),
                    500, UNEXPECTED);
        }

        @Test
        @DisplayName("the client header in any letter case selects mobile mode")
        void headerCase() throws Exception {
            when(userService.login(any(), any())).thenThrow(new IllegalStateException("database down"));

            assertMobile(perform(login().header("x-client", "MOBILE")), 500, UNEXPECTED);
        }

        @Test
        @DisplayName("browser login: unchanged")
        void browserLogin() throws Exception {
            when(userService.verify(any())).thenThrow(new IllegalStateException("database down"));

            MockHttpServletResponse response = perform(login());

            assertThat(response.getStatus()).isEqualTo(500);
            assertThat(response.getHeaderNames()).containsExactly("Content-Type");
            assertThat(response.getContentAsString()).isEqualTo(WEB_UNEXPECTED);
        }
    }

    @Test
    @DisplayName("answers built by the mobile handler keep no-store")
    void handlerAnswers() throws Exception {
        when(mobileSessions.findSessionId(anyString())).thenReturn(Optional.empty());
        when(refreshLimiter.acquireForUnknownToken(anyString())).thenReturn(Optional.empty());
        when(mobileSessions.refresh(anyString(), anyString(), any()))
                .thenReturn(new MobileSessionService.RefreshOutcome.Rejected());

        assertMobile(perform(mobile(json(post("/api/v1/auth/refresh"), "{\"refreshToken\":\"token\"}"))),
                401, "{\"statusCode\":401,\"message\":\"Please login again.\"}");
        assertMobile(perform(mobile(json(post("/api/v1/auth/logout"), "{}"))),
                200, "{\"message\":\"Logout successful\"}");
    }

    // ---------------------------------------------------------------- helpers

    private MockHttpServletResponse perform(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse();
    }

    private MockHttpServletRequestBuilder mobile(MockHttpServletRequestBuilder request) {
        return request.header("X-Client", "mobile").header("X-Device-Id", phone);
    }

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder request, String body) {
        return request.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private static MockHttpServletRequestBuilder login() {
        return json(post("/api/v1/auth/login"), "{\"username\":\"john.doe\",\"password\":\"Str0ng@Pass\"}");
    }

    private static MockHttpServletRequestBuilder verifyMfa() {
        return json(post("/api/v1/auth/mfa/verify"), "{\"identifier\":\"john.doe@example.com\",\"otp\":\"123456\"}");
    }

    /** @param body the exact body, or {@code null} to check only the rest */
    private static void assertMobile(MockHttpServletResponse response, int status, String body) throws Exception {
        assertThat(response.getStatus()).isEqualTo(status);
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getHeaders("Cache-Control")).hasSize(1);
        assertThat(response.getContentType()).isEqualTo("application/json");
        assertThat(response.getHeaders("Set-Cookie")).isEmpty();
        if (body != null) {
            assertThat(response.getContentAsString()).isEqualTo(body);
        }
        if (status != 429) {
            assertThat(response.getHeader("Retry-After")).isNull();
        }
    }
}
