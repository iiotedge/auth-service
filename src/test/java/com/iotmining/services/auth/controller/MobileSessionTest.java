package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.clients.NotificationClient;
import com.iotmining.services.auth.clients.PushRegistrationCleanup;
import com.iotmining.services.auth.configuration.MobileSessionProperties;
import com.iotmining.services.auth.configuration.PushCleanupProperties;
import com.iotmining.services.auth.dto.ChangePasswordDTO;
import com.iotmining.services.auth.dto.PasswordResetConfirmDTO;
import com.iotmining.services.auth.entity.RefreshToken;
import com.iotmining.services.auth.entity.Role;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.exceptions.GlobalExceptionHandler;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.repository.RoleRepository;
import com.iotmining.services.auth.repository.UserRepository;
import com.iotmining.services.auth.security.UserPrincipal;
import com.iotmining.services.auth.services.MobileRefreshLimiter;
import com.iotmining.services.auth.services.MobileSessionService;
import com.iotmining.services.auth.services.MobileSessionService.RefreshOutcome;
import com.iotmining.services.auth.services.OtpStore;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.services.UserLoginDataService;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.support.MutableClock;
import com.iotmining.services.auth.support.PersistenceTestConfig;
import com.iotmining.services.auth.support.StubNotificationServer;
import com.iotmining.services.auth.support.StubNotificationServer.Call;
import com.iotmining.services.auth.support.TestDataFactory;
import com.iotmining.services.auth.util.JwtTokenProvider;
import io.jsonwebtoken.Claims;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.persistence.EntityManagerFactory;
import jakarta.servlet.http.Cookie;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.orm.jpa.support.OpenEntityManagerInViewInterceptor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.servlet.handler.WebRequestHandlerInterceptorAdapter;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Login, MFA verification, refresh and logout with {@code X-Client: mobile},
 * alone and next to a browser session. Controller, services and repositories
 * are real; see {@link PersistenceTestConfig} for running this on Postgres.
 */
@SpringBootTest(
        classes = PersistenceTestConfig.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = "spring.config.name=auth-persistence-test")
@Import({AuthenticationController.class, MobileAuthHandler.class, UserService.class, RefreshTokenService.class,
        MobileSessionService.class, PushRegistrationCleanup.class, MobileSessionTest.Beans.class})
@DisplayName("Mobile sessions")
class MobileSessionTest {

    private static final Duration LIFETIME = Duration.ofDays(30);
    private static final Duration GRACE = Duration.ofSeconds(30);
    private static final int MAX_DEVICES = 10;
    private static final String CODE = "123456";
    private static final byte[] MALFORMED_UTF_32 = {0, 0, 0, '{', 0x7f, 0x7f, 0x7f, 0x7f, 1, 1, 1, 1};
    private static final String LOGIN_AGAIN = "{\"statusCode\":401,\"message\":\"Please login again.\"}";
    private static final String TOO_MANY = "{\"statusCode\":429,\"message\":\"Too many requests. Please try again later.\"}";
    private static final StubNotificationServer NOTIFICATION = StubNotificationServer.start();

    @DynamicPropertySource
    static void notificationService(DynamicPropertyRegistry registry) {
        registry.add("notification.service.url", NOTIFICATION::url);
    }

    @AfterAll
    static void stopNotificationService() {
        NOTIFICATION.close();
    }

    @TestConfiguration
    static class Beans {
        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.now());
        }

        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }

        /** The real store on a map instead of Redis, with a fixed code. */
        @Bean
        OtpStore otpStore() {
            Map<String, Object> records = new ConcurrentHashMap<>();
            RedisTemplate<String, Object> redis = mock();
            ValueOperations<String, Object> values = mock();
            when(redis.opsForValue()).thenReturn(values);
            when(values.get(anyString())).thenAnswer(call -> records.get(call.<String>getArgument(0)));
            doAnswer(call -> records.put(call.getArgument(0), call.getArgument(1)))
                    .when(values).set(anyString(), any(), any(Duration.class));
            when(redis.delete(anyString())).thenAnswer(call -> records.remove(call.<String>getArgument(0)) != null);
            return new OtpStore(redis) {
                @Override
                public String generateCode() {
                    return CODE;
                }
            };
        }

        @Bean
        MobileSessionProperties mobileSessionProperties() {
            return new MobileSessionProperties(LIFETIME.toMillis(), GRACE.toMillis(), MAX_DEVICES, 10, 300);
        }

        @Bean
        PushCleanupProperties pushCleanupProperties() {
            return new PushCleanupProperties(true, 2, 20);
        }
    }

    @MockitoBean private AuthenticationManager authenticationManager;
    @MockitoBean private UserLoginDataService userLoginDataService;
    @MockitoBean private PasswordEncoder passwordEncoder;
    @MockitoBean private RestTemplate restTemplate;
    @MockitoBean private NotificationClient notificationClient;
    @MockitoBean private StringRedisTemplate redis;
    @MockitoBean private MobileRefreshLimiter refreshLimiter;

    @Autowired private AuthenticationController controller;
    @Autowired private UserService userService;
    @Autowired private RefreshTokenService refreshTokenService;
    @Autowired private RefreshTokenRepository refreshTokens;
    @Autowired private UserRepository users;
    @Autowired private RoleRepository roles;
    @Autowired private MobileSessionService mobileSessions;
    @Autowired private OtpStore otpStore;
    @Autowired private TransactionTemplate transactions;
    @Autowired private EntityManagerFactory entityManagerFactory;
    @Autowired private MutableClock clock;
    @Autowired private MeterRegistry meters;

    private final ObjectMapper json = new ObjectMapper();
    private final String phone = UUID.randomUUID().toString();
    private final String tablet = UUID.randomUUID().toString();
    private final Map<String, Double> countsAtStart = new HashMap<>();
    private MockMvc mockMvc;
    private User user;

    @BeforeEach
    void setUp() {
        TestDataFactory.initJwtProvider();
        // One persistence context per request, as with spring.jpa.open-in-view.
        OpenEntityManagerInViewInterceptor openInView = new OpenEntityManagerInViewInterceptor();
        openInView.setEntityManagerFactory(entityManagerFactory);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(new WebRequestHandlerInterceptorAdapter(openInView))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
        user = saveUser("john.doe", roles.save(new Role("ROLE_USER")));
        signInAs(user);
        when(restTemplate.postForEntity(anyString(), any(), eq(String.class))).thenReturn(ResponseEntity.ok(""));
        when(passwordEncoder.encode(anyString())).thenReturn("new-hash");
        meters.get("auth.mobile.refresh").counters()
                .forEach(counter -> countsAtStart.put(counter.getId().getTag("result"), counter.count()));
        NOTIFICATION.reset();
    }

    @AfterEach
    void tearDown() {
        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
    }

    @Nested
    @DisplayName("login")
    class Login {

        @Test
        @DisplayName("returns the refresh token in the body and sets no cookie")
        void success() throws Exception {
            MockHttpServletResponse response = perform(mobile(login(), phone));

            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            JsonNode body = body(response);
            assertThat(fieldNames(body)).containsExactlyInAnyOrder("statusCode", "message", "data");
            assertThat(body.get("statusCode").asInt()).isEqualTo(200);
            assertThat(body.get("message").asText()).isEqualTo("Login successful");
            JsonNode data = body.get("data");
            assertThat(fieldNames(data)).containsExactlyInAnyOrder(
                    "accessToken", "isAccountActive", "refreshToken", "refreshExpiresAt");
            assertThat(data.get("refreshExpiresAt").asLong())
                    .isEqualTo(clock.instant().plus(LIFETIME).toEpochMilli());
            assertMobileAccessToken(data.get("accessToken").asText(), phone);
        }

        @Test
        @DisplayName("stores a hash of the token, the client type and the device")
        void storesHash() throws Exception {
            String token = mobileLogin(phone);

            RefreshToken stored = onlyRow();
            assertThat(token).matches("[\\w-]{43}");
            assertThat(stored.getToken()).matches("sha256:[0-9a-f]{64}").doesNotContain(token);
            assertThat(stored.getClientType()).isEqualTo("mobile");
            assertThat(stored.getDeviceId()).isEqualTo(phone);
            assertThat(stored.getIpAddress()).isNull();
            assertThat(stored.getRotatedAt()).isNull();
            assertThat(stored.getParentId()).isNull();
            assertThat(stored.getSupersededAt()).isNull();
            assertThat(stored.isRevoked()).isFalse();
        }

        @Test
        @DisplayName("works the same through MFA verification")
        void afterMfa() throws Exception {
            enableMfa();
            perform(mobile(login(), phone));

            MockHttpServletResponse response = perform(mobile(verifyMfa(CODE), phone));

            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            JsonNode data = body(response).get("data");
            assertMobileAccessToken(data.get("accessToken").asText(), phone);
            assertThat(data.get("refreshExpiresAt").asLong())
                    .isEqualTo(clock.instant().plus(LIFETIME).toEpochMilli());
            assertRefreshes(data.get("refreshToken").asText(), phone);
        }

        @Test
        @DisplayName("returns no refresh token while the second factor is missing")
        void mfaRequired() throws Exception {
            enableMfa();

            MockHttpServletResponse response = perform(mobile(login(), phone));

            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            assertThat(response.getContentAsString()).isEqualTo("{\"identifier\":\"john.doe@iotmining.com\","
                    + "\"mfaRequired\":true,\"message\":\"MFA verification required\",\"statusCode\":200}");
            assertNoSessions();
        }

        @Test
        @DisplayName("returns no refresh token for a wrong password or code")
        void failed() throws Exception {
            when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("no"));

            MockHttpServletResponse wrongPassword = perform(mobile(login(), phone));
            MockHttpServletResponse wrongCode = perform(mobile(verifyMfa("000000"), phone));

            assertThat(wrongPassword.getStatus()).isEqualTo(401);
            assertThat(wrongPassword.getContentAsString())
                    .isEqualTo("{\"message\":\"Invalid username or password\",\"statusCode\":401}");
            assertNoStoreAndNoCookie(wrongPassword);
            assertThat(wrongCode.getStatus()).isEqualTo(400);
            assertNoStoreAndNoCookie(wrongCode);
            assertNoSessions();
        }

        @Test
        @DisplayName("succeeds without a refresh token when the device id is missing or not a UUID")
        void withoutDeviceId() throws Exception {
            for (MockHttpServletRequestBuilder request : List.of(
                    login().header("X-Client", "mobile"),
                    mobile(login(), ""),
                    mobile(login(), "my-phone"),
                    mobile(login(), "1-1-1-1-1"),
                    mobile(login(), phone + "0"))) {
                assertNoRefreshToken(perform(request));
            }
            enableMfa();
            perform(login().header("X-Client", "mobile"));
            assertNoRefreshToken(perform(verifyMfa(CODE).header("X-Client", "mobile")));
            assertNoSessions();
        }

        private void assertNoRefreshToken(MockHttpServletResponse response) throws Exception {
            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            JsonNode data = body(response).get("data");
            assertThat(fieldNames(data)).containsExactly("accessToken", "isAccountActive");
            assertThat(claims(data.get("accessToken").asText())).doesNotContainKeys("client", "did");
        }

        @Test
        @DisplayName("accepts the client header in any letter case")
        void headerCase() throws Exception {
            MockHttpServletResponse response = perform(login()
                    .header("x-client", "Mobile").header("x-device-id", phone.toUpperCase()));

            assertNoStoreAndNoCookie(response);
            assertRefreshes(body(response).get("data").get("refreshToken").asText(), phone);
        }

        @Test
        @DisplayName("ignores a refresh cookie that comes along")
        void ignoresCookie() throws Exception {
            String cookie = webLogin();

            MockHttpServletResponse response = perform(mobile(login(), phone).cookie(cookie(cookie)));

            assertNoStoreAndNoCookie(response);
            assertThat(body(response).get("data").get("refreshToken").asText()).isNotEqualTo(cookie);
            webRefresh(cookie);
        }
    }

    @Nested
    @DisplayName("login while the account changes")
    class LoginDuringChange {

        @Test
        @DisplayName("opens no session when the password was reset after it was checked")
        void passwordReset() throws Exception {
            afterPasswordCheck(MobileSessionTest.this::resetPassword);

            assertLoginAgain(perform(mobile(login(), phone)));
            assertNoSessions();

            signInAs(user);
            assertRefreshes(mobileLogin(phone), phone);
        }

        @Test
        @DisplayName("opens no session when the password was reset before the second factor")
        void passwordResetBeforeSecondFactor() throws Exception {
            enableMfa();
            perform(mobile(login(), phone));
            resetPassword();

            assertLoginAgain(perform(mobile(verifyMfa(CODE), phone)));
            assertNoSessions();

            perform(mobile(login(), phone));
            assertRefreshes(token(perform(mobile(verifyMfa(CODE), phone))), phone);
        }

        @Test
        @DisplayName("opens no session when the second factor does not name the password it belongs to")
        void secondFactorWithoutPassword() throws Exception {
            enableMfa();
            otpStore.saveNew(OtpStore.PURPOSE_LOGIN_MFA, user.getEmail(), CODE,
                    Map.of("userId", user.getUserId().toString()), Duration.ofMinutes(5));

            assertLoginAgain(perform(mobile(verifyMfa(CODE), phone)));
            assertNoSessions();
        }

        @Test
        @DisplayName("opens no session when the account was disabled after the password was checked")
        void disabled() throws Exception {
            afterPasswordCheck(() -> users.updateUserStatus(user.getUserId(), false));

            assertLoginAgain(perform(mobile(login(), phone)));
            assertNoSessions();
        }

        @Test
        @DisplayName("waits for a password reset in progress and then opens no session")
        void passwordResetInProgress() throws Exception {
            MockHttpServletResponse response = whileNotCommitted(
                    MobileSessionTest.this::resetPassword,
                    () -> perform(mobile(login(), phone)));

            assertLoginAgain(response);
            assertNoSessions();
        }

        /** Runs the change during the next logins, between checking the password and opening the session. */
        private void afterPasswordCheck(Runnable change) {
            when(authenticationManager.authenticate(any())).thenAnswer(invocation -> {
                UserPrincipal checked = new UserPrincipal(users.findById(user.getUserId()).orElseThrow());
                // Another request: it must not share the persistence context of this one.
                CompletableFuture.runAsync(change).get(20, TimeUnit.SECONDS);
                return new UsernamePasswordAuthenticationToken(checked, null, List.of());
            });
        }
    }

    @Nested
    @DisplayName("refresh")
    class Refresh {

        @Test
        @DisplayName("returns a new access token and a new refresh token")
        void success() throws Exception {
            String first = mobileLogin(phone);
            clock.advance(Duration.ofDays(1));

            MockHttpServletResponse response = perform(mobileRefresh(first, phone));

            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            JsonNode body = body(response);
            assertThat(fieldNames(body)).containsExactly("accessToken", "refreshToken", "refreshExpiresAt");
            assertMobileAccessToken(body.get("accessToken").asText(), phone);
            assertThat(body.get("refreshToken").asText()).matches("[\\w-]{43}").isNotEqualTo(first);
            assertThat(body.get("refreshExpiresAt").asLong())
                    .isEqualTo(clock.instant().plus(LIFETIME).toEpochMilli());
            assertThat(count("ok")).isEqualTo(1);
        }

        @Test
        @DisplayName("works from another address")
        void otherAddress() throws Exception {
            String token = token(perform(mobile(login(), phone).header("X-Forwarded-For", "203.0.113.7")));

            MockHttpServletResponse response =
                    perform(mobileRefresh(token, phone).header("X-Forwarded-For", "198.51.100.9"));

            assertThat(response.getStatus()).isEqualTo(200);
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "{}", "null", "[]", "\"text\"", "{not json", "{\"refreshToken\":null}",
                "{\"refreshToken\":\" \"}", "{\"refreshToken\":{}}", "{\"token\":\"x\"}"})
        @DisplayName("answers 400 when the body has no refresh token")
        void withoutToken(String content) throws Exception {
            assertBadRequest(perform(mobile(post("/api/v1/auth/refresh"), phone)
                    .contentType(MediaType.APPLICATION_JSON).content(content)));
        }

        @Test
        @DisplayName("answers 400 when the body is not text in a known encoding")
        void malformedEncoding() throws Exception {
            assertBadRequest(perform(mobile(post("/api/v1/auth/refresh"), phone)
                    .contentType(MediaType.APPLICATION_JSON).content(MALFORMED_UTF_32)));
        }

        @Test
        @DisplayName("answers 400 when the body is too large")
        void oversizedBody() throws Exception {
            assertBadRequest(perform(mobileRefresh("x".repeat(10_000), phone)));
        }

        @Test
        @DisplayName("answers 400 when the device id is missing or not a UUID, and keeps the session")
        void withoutDeviceId() throws Exception {
            String token = mobileLogin(phone);

            assertBadRequest(perform(post("/api/v1/auth/refresh").header("X-Client", "mobile")
                    .contentType(MediaType.APPLICATION_JSON).content(tokenBody(token))));
            assertBadRequest(perform(mobileRefresh(token, "my-phone")));

            assertRefreshes(token, phone);
        }

        @Test
        @DisplayName("answers 400 when only the cookie is presented, and leaves the cookie alone")
        void cookieOnly() throws Exception {
            String cookie = webLogin();

            for (MockHttpServletRequestBuilder request : List.of(
                    post("/api/v1/auth/refresh").header("X-Client", "mobile"),
                    mobile(post("/api/v1/auth/refresh"), phone),
                    mobile(post("/api/v1/auth/refresh"), phone)
                            .contentType(MediaType.APPLICATION_JSON).content("{}"))) {
                MockHttpServletResponse response = perform(request.cookie(cookie(cookie)));

                assertBadRequest(response);
                assertThat(response.getContentAsString()).doesNotContain(cookie);
            }

            assertThat(onlyRow().isRevoked()).isFalse();
            webRefresh(cookie);
        }

        @Test
        @DisplayName("uses the token in the body when an old cookie comes along")
        void bodyWinsOverCookie() throws Exception {
            String cookie = webLogin();
            String token = mobileLogin(phone);

            MockHttpServletResponse response = perform(mobileRefresh(token, phone).cookie(cookie(cookie)));

            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            webRefresh(cookie);
        }

        @Test
        @DisplayName("does not find the value of a browser cookie")
        void cookieValueInBody() throws Exception {
            String cookie = webLogin();

            assertLoginAgain(perform(mobileRefresh(cookie, phone)));

            assertThat(count("unknown")).isEqualTo(1);
            webRefresh(cookie);
        }

        @Test
        @DisplayName("does not find the stored form of a token")
        void storedValueInBody() throws Exception {
            String token = mobileLogin(phone);

            assertLoginAgain(perform(mobileRefresh(onlyRow().getToken(), phone)));

            assertRefreshes(token, phone);
        }

        @Test
        @DisplayName("answers 401 for an unknown token")
        void unknown() throws Exception {
            assertLoginAgain(perform(mobileRefresh("unknown", phone)));
            assertThat(count("unknown")).isEqualTo(1);
        }

        @Test
        @DisplayName("accepts a token until 30 days after the last refresh")
        void expiry() throws Exception {
            String first = mobileLogin(phone);
            clock.advance(LIFETIME.minusMillis(1));
            String second = assertRefreshes(first, phone);
            clock.advance(LIFETIME.minusMillis(1));
            String third = assertRefreshes(second, phone);
            clock.advance(LIFETIME);

            assertLoginAgain(perform(mobileRefresh(third, phone)));
            assertThat(count("expired")).isEqualTo(1);
        }

        @Test
        @DisplayName("keeps the session when an expired token of it is presented")
        void expiredToken() throws Exception {
            String first = mobileLogin(phone);
            clock.advance(LIFETIME.minusHours(1));
            String second = assertRefreshes(first, phone);
            clock.advance(Duration.ofHours(1));

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertThat(count("expired")).isEqualTo(1);
            assertRefreshes(second, phone);
        }

        @Test
        @DisplayName("answers 429 with a waiting time when the limit is reached, and keeps the session")
        void limitReached() throws Exception {
            String token = mobileLogin(phone);
            when(refreshLimiter.acquireForSession(onlyRow().getFamilyId()))
                    .thenReturn(Optional.of(Duration.ofMillis(41_200)))
                    .thenReturn(Optional.empty());

            MockHttpServletResponse response = perform(mobileRefresh(token, phone));

            assertThat(response.getStatus()).isEqualTo(429);
            assertNoStoreAndNoCookie(response);
            assertThat(response.getHeader("Retry-After")).isEqualTo("42");
            assertThat(response.getContentAsString()).isEqualTo(
                    "{\"statusCode\":429,\"message\":\"Too many requests. Please try again later.\"}");
            assertThat(onlyRow().getRotatedAt()).isNull();
            assertRefreshes(token, phone);
        }

        @Test
        @DisplayName("counts an unknown token for the connection address, and every token of a session for the session")
        void limitedBy() throws Exception {
            String first = mobileLogin(phone);
            UUID session = onlyRow().getFamilyId();
            String second = assertRefreshes(first, phone);
            assertRefreshes(second, phone);
            perform(mobileRefresh(first, phone));
            verify(refreshLimiter, times(3)).acquireForSession(session);
            verify(refreshLimiter, never()).acquireForUnknownToken(anyString());

            perform(from("203.0.113.7", mobileRefresh(second, phone)).header("X-Forwarded-For", "198.51.100.1"));
            perform(mobileRefresh(webLogin(), phone).header("X-Forwarded-For", "203.0.113.8, 10.0.0.1"));
            verify(refreshLimiter).acquireForUnknownToken("203.0.113.7");
            verify(refreshLimiter).acquireForUnknownToken("127.0.0.1");
            verifyNoMoreInteractions(refreshLimiter);
        }

        @Test
        @DisplayName("ends the session once the account is disabled, also for the time after it is enabled again")
        void disabledAccount() throws Exception {
            String onTablet = mobileLogin(tablet);
            String token = mobileLogin(phone);
            users.updateUserStatus(user.getUserId(), false);

            assertLoginAgain(perform(mobileRefresh(token, phone)));
            assertThat(count("disabled")).isEqualTo(1);

            users.updateUserStatus(user.getUserId(), true);
            assertLoginAgain(perform(mobileRefresh(token, phone)));
            assertThat(count("unknown")).isEqualTo(1);
            assertRefreshes(onTablet, tablet);
        }

        @Test
        @DisplayName("puts the current roles into the access token")
        void changedRoles() throws Exception {
            String token = mobileLogin(phone);
            user.setRoles(new HashSet<>(Set.of(roles.save(new Role("ROLE_ADMIN")))));
            users.save(user);

            JsonNode body = body(perform(mobileRefresh(token, phone)));

            assertThat(claims(body.get("accessToken").asText()).get("role")).isEqualTo(List.of("ROLE_ADMIN"));
        }
    }

    @Nested
    @DisplayName("a token that was already used")
    class UsedToken {

        @Test
        @DisplayName("gets another successor within 30 seconds, and either successor can be used")
        void withinGraceTime() throws Exception {
            for (int used = 0; used < 2; used++) {
                String first = mobileLogin(phone);
                String second = assertRefreshes(first, phone);
                clock.advance(GRACE.minusMillis(1));
                String third = assertRefreshes(first, phone);
                assertThat(third).isNotEqualTo(second);

                String next = assertRefreshes(List.of(second, third).get(used), phone);

                assertRefreshes(next, phone);
                assertThat(refreshTokens.findAll()).extracting(RefreshToken::getFamilyId).hasSize(5)
                        .containsOnly(refreshTokens.findAll().get(0).getFamilyId());
            }
            assertThat(count("grace")).isEqualTo(2);
            assertThat(count("ok")).isEqualTo(6);
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        @DisplayName("two holders of one token: the session ends when the second one goes on")
        void twoHolders(boolean firstGoesOnFirst) throws Exception {
            String shared = mobileLogin(phone);
            String one = assertRefreshes(shared, phone);
            String two = assertRefreshes(shared, phone);

            String winner = assertRefreshes(firstGoesOnFirst ? one : two, phone);
            clock.advance(Duration.ofDays(3));
            winner = assertRefreshes(winner, phone);
            assertLoginAgain(perform(mobileRefresh(firstGoesOnFirst ? two : one, phone)));

            assertThat(count("superseded")).isEqualTo(1);
            assertNoSessions();
            assertLoginAgain(perform(mobileRefresh(winner, phone)));
        }

        @Test
        @DisplayName("ends the session once a successor was used, also within 30 seconds")
        void successorUsed() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            String third = assertRefreshes(second, phone);

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertThat(count("replay")).isEqualTo(1);
            assertNoSessions();
            assertLoginAgain(perform(mobileRefresh(third, phone)));
        }

        @Test
        @DisplayName("gets one new token after 30 seconds, in place of the successors nobody used")
        void lostAnswer() throws Exception {
            String first = mobileLogin(phone);
            assertRefreshes(first, phone);
            String third = assertRefreshes(first, phone);
            clock.advance(Duration.ofHours(1));

            String fourth = assertRefreshes(first, phone);
            assertThat(count("recovered")).isEqualTo(1);
            String fifth = assertRefreshes(fourth, phone);

            assertThat(refreshTokens.findAll().stream().filter(row -> row.getSupersededAt() != null)).hasSize(2);
            assertLoginAgain(perform(mobileRefresh(third, phone)));
            assertThat(count("superseded")).isEqualTo(1);
            assertLoginAgain(perform(mobileRefresh(fifth, phone)));
        }

        @Test
        @DisplayName("does not bring back a successor that was replaced")
        void replacedSuccessor() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            clock.advance(GRACE);
            String third = assertRefreshes(first, phone);

            assertLoginAgain(perform(mobileRefresh(second, phone)));

            assertThat(count("superseded")).isEqualTo(1);
            assertNoSessions();
            assertLoginAgain(perform(mobileRefresh(third, phone)));
        }

        @Test
        @DisplayName("gets no more time by being used again")
        void timeIsNotExtended() throws Exception {
            String first = mobileLogin(phone);
            assertRefreshes(first, phone);
            clock.advance(GRACE.minusMillis(1));
            assertRefreshes(first, phone);
            assertThat(count("grace")).isEqualTo(1);
            clock.advance(Duration.ofMillis(1));
            assertRefreshes(first, phone);
            assertThat(count("recovered")).isEqualTo(1);
            clock.advance(Duration.ofHours(24).minus(GRACE).minusMillis(1));
            assertRefreshes(first, phone);
            assertThat(count("recovered")).isEqualTo(2);
            clock.advance(Duration.ofMillis(1));

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertThat(count("replay")).isEqualTo(1);
            assertNoSessions();
        }

        @Test
        @DisplayName("gets 50 successors at most")
        void numberOfSuccessors() throws Exception {
            String token = mobileLogin(phone);
            for (int i = 0; i < 50; i++) {
                assertRefreshes(token, phone);
            }

            assertLoginAgain(perform(mobileRefresh(token, phone)));

            assertThat(count("replay")).isEqualTo(1);
            assertNoSessions();
        }

        @Test
        @DisplayName("of a super admin gets another successor within 30 seconds only")
        void superAdmin() throws Exception {
            user.setRoles(new HashSet<>(Set.of(roles.save(new Role("ROLE_SUPER_ADMIN")))));
            users.save(user);
            String first = mobileLogin(phone);
            clock.advance(Duration.ofDays(2));
            assertRefreshes(first, phone);
            clock.advance(GRACE.minusMillis(1));
            assertRefreshes(first, phone);
            clock.advance(Duration.ofMillis(1));

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertThat(count("grace")).isEqualTo(1);
            assertThat(count("replay")).isEqualTo(1);
            assertNoSessions();
        }

        @Test
        @DisplayName("ends only the session it belongs to")
        void otherSessionsStay() throws Exception {
            String cookie = webLogin();
            String onTablet = mobileLogin(tablet);
            String first = mobileLogin(phone);
            assertRefreshes(assertRefreshes(first, phone), phone);

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertRefreshes(onTablet, tablet);
            webRefresh(cookie);
        }
    }

    @Nested
    @DisplayName("a token that was replaced before it was used")
    class SupersededToken {

        @Test
        @DisplayName("ends the session when it comes from another device")
        void otherDevice() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            assertRefreshes(assertRefreshes(first, phone), phone);

            assertLoginAgain(perform(mobileRefresh(second, tablet)));

            assertThat(count("superseded")).isEqualTo(1);
            assertNoSessions();
        }

        @Test
        @DisplayName("ends the session when it has expired")
        void expired() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            String third = assertRefreshes(first, phone);
            clock.advance(LIFETIME.minusDays(1));
            String fourth = assertRefreshes(third, phone);
            clock.advance(Duration.ofDays(1));

            assertLoginAgain(perform(mobileRefresh(second, phone)));

            assertThat(count("superseded")).isEqualTo(1);
            assertLoginAgain(perform(mobileRefresh(fourth, phone)));
        }
    }

    @Nested
    @DisplayName("a token from another device")
    class OtherDevice {

        @Test
        @DisplayName("ends the session")
        void current() throws Exception {
            String token = mobileLogin(phone);

            assertLoginAgain(perform(mobileRefresh(token, tablet)));

            assertThat(count("device_mismatch")).isEqualTo(1);
            assertNoSessions();
            assertLoginAgain(perform(mobileRefresh(token, phone)));
        }

        @Test
        @DisplayName("ends the session also when it has expired")
        void expired() throws Exception {
            String first = mobileLogin(phone);
            clock.advance(LIFETIME.minusHours(1));
            String second = assertRefreshes(first, phone);
            clock.advance(Duration.ofHours(1));

            assertLoginAgain(perform(mobileRefresh(first, tablet)));

            assertThat(count("device_mismatch")).isEqualTo(1);
            assertLoginAgain(perform(mobileRefresh(second, phone)));
        }

        @Test
        @DisplayName("gets no successor after it was used")
        void used() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);

            assertLoginAgain(perform(mobileRefresh(first, tablet)));

            assertThat(count("device_mismatch")).isEqualTo(1);
            assertLoginAgain(perform(mobileRefresh(second, phone)));
        }
    }

    @Nested
    @DisplayName("in browser mode")
    class BrowserMode {

        @Test
        @DisplayName("a mobile token in the cookie is not found")
        void mobileTokenAsCookie() throws Exception {
            String token = mobileLogin(phone);

            for (String value : List.of(token, onlyRow().getToken())) {
                MockHttpServletResponse response =
                        perform(post("/api/v1/auth/refresh").cookie(cookie(value)));
                assertThat(response.getStatus()).isEqualTo(200);
                assertThat(body(response).get("message").asText())
                        .isEqualTo("Refresh token not found, please login again.");
                assertThat(body(response).has("accessToken")).isFalse();

                perform(post("/api/v1/auth/logout").cookie(cookie(value)));
            }

            assertRefreshes(token, phone);
        }

        @Test
        @DisplayName("a mobile token in the body is ignored")
        void mobileTokenInBody() throws Exception {
            String token = mobileLogin(phone);

            MockHttpServletResponse response = perform(post("/api/v1/auth/refresh").header("X-Device-Id", phone)
                    .contentType(MediaType.APPLICATION_JSON).content(tokenBody(token)));

            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(body(response).get("message").asText()).isEqualTo("Refresh Token Cookie missing");
            assertRefreshes(token, phone);
        }
    }

    @Nested
    @DisplayName("several clients of one user")
    class SeveralClients {

        @Test
        @DisplayName("a browser and two devices stay signed in while they refresh in turn")
        void browserAndDevices() throws Exception {
            String onPhone = mobileLogin(phone);
            String cookie = webLogin();
            String onTablet = mobileLogin(tablet);

            for (int round = 0; round < 3; round++) {
                clock.advance(Duration.ofMinutes(30));
                onPhone = assertRefreshes(onPhone, phone);
                cookie = webRefresh(cookie);
                onTablet = assertRefreshes(onTablet, tablet);
            }

            String secondBrowser = webLogin();
            assertRefreshes(onPhone, phone);
            assertRefreshes(onTablet, tablet);
            webRefresh(secondBrowser);
        }

        @Test
        @DisplayName("a new login on a device replaces only the session of that device")
        void sameDeviceAgain() throws Exception {
            String cookie = webLogin();
            String onTablet = mobileLogin(tablet);
            String before = mobileLogin(phone);

            String after = mobileLogin(phone);

            assertLoginAgain(perform(mobileRefresh(before, phone)));
            assertRefreshes(after, phone);
            assertRefreshes(onTablet, tablet);
            webRefresh(cookie);
        }

        @Test
        @DisplayName("the 11th device takes the place of the one used least recently")
        void deviceLimit() throws Exception {
            User other = saveUser("jane.doe", user.getRoles().iterator().next());
            signInAs(other);
            String otherUsersDevice = UUID.randomUUID().toString();
            String otherUsersToken = mobileLogin(otherUsersDevice);
            signInAs(user);
            String cookie = webLogin();
            List<String> devices = new ArrayList<>();
            List<String> tokens = new ArrayList<>();
            for (int i = 0; i < MAX_DEVICES; i++) {
                clock.advance(Duration.ofMinutes(1));
                devices.add(UUID.randomUUID().toString());
                tokens.add(mobileLogin(devices.get(i)));
            }
            clock.advance(Duration.ofMinutes(1));
            tokens.set(0, assertRefreshes(tokens.get(0), devices.get(0)));
            clock.advance(Duration.ofMinutes(1));

            String eleventh = mobileLogin(phone);

            assertThat(refreshTokens.findMobileDeviceIdsByLastUse(user)).hasSize(MAX_DEVICES);
            assertLoginAgain(perform(mobileRefresh(tokens.get(1), devices.get(1))));
            assertRefreshes(tokens.get(0), devices.get(0));
            for (int i = 2; i < MAX_DEVICES; i++) {
                assertRefreshes(tokens.get(i), devices.get(i));
            }
            assertRefreshes(eleventh, phone);
            assertRefreshes(otherUsersToken, otherUsersDevice);
            webRefresh(cookie);
        }

        @Test
        @DisplayName("a password reset ends all sessions")
        void passwordReset() throws Exception {
            String cookie = webLogin();
            String onPhone = mobileLogin(phone);
            String onTablet = mobileLogin(tablet);

            resetPassword();

            assertNoSessions();
            assertLoginAgain(perform(mobileRefresh(onPhone, phone)));
            assertLoginAgain(perform(mobileRefresh(onTablet, tablet)));
            assertThat(body(perform(post("/api/v1/auth/refresh").cookie(cookie(cookie)))).has("accessToken")).isFalse();
        }
    }

    @Nested
    @DisplayName("logout")
    class Logout {

        @Test
        @DisplayName("ends the session, so that none of its tokens works any more")
        void success() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);

            assertLoggedOut(perform(mobileLogout(tokenBody(second))));

            assertLoginAgain(perform(mobileRefresh(second, phone)));
            assertLoginAgain(perform(mobileRefresh(first, phone)));
        }

        @Test
        @DisplayName("ends the session with a token that was already rotated")
        void rotatedToken() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            clock.advance(Duration.ofHours(1));

            assertLoggedOut(perform(mobileLogout(tokenBody(first))));

            assertLoginAgain(perform(mobileRefresh(second, phone)));
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "{}", "{not json", "{\"refreshToken\":\"unknown\"}"})
        @DisplayName("answers the same without a known token")
        void withoutSession(String content) throws Exception {
            String token = mobileLogin(phone);

            assertLoggedOut(perform(mobileLogout(content)));

            assertRefreshes(token, phone);
        }

        @Test
        @DisplayName("answers the same when the body is not text in a known encoding")
        void malformedEncoding() throws Exception {
            assertLoggedOut(perform(mobile(post("/api/v1/auth/logout"), phone)
                    .contentType(MediaType.APPLICATION_JSON).content(MALFORMED_UTF_32)));
        }

        @Test
        @DisplayName("leaves the browser and other devices signed in")
        void otherSessionsStay() throws Exception {
            String cookie = webLogin();
            String onTablet = mobileLogin(tablet);
            String onPhone = mobileLogin(phone);

            assertLoggedOut(perform(mobileLogout(tokenBody(onPhone)).cookie(cookie(cookie))));
            assertLoggedOut(perform(mobileLogout(tokenBody(cookie))));

            assertRefreshes(onTablet, tablet);
            webRefresh(cookie);
        }

        private MockHttpServletRequestBuilder mobileLogout(String content) {
            return mobile(post("/api/v1/auth/logout"), phone)
                    .contentType(MediaType.APPLICATION_JSON).content(content);
        }

        private void assertLoggedOut(MockHttpServletResponse response) throws Exception {
            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            assertThat(response.getContentAsString()).isEqualTo("{\"message\":\"Logout successful\"}");
        }
    }

    @Nested
    @DisplayName("at the same moment")
    class Parallel {

        private static final int ROUNDS = 25;

        @Test
        @DisplayName("two refreshes with one token both succeed, and the successor that is used first stays valid")
        void twoRefreshes() throws Exception {
            String token = mobileLogin(phone);
            String unused = null;

            for (int round = 1; round <= ROUNDS; round++) {
                String current = token;
                List<MockHttpServletResponse> responses = inParallel(
                        () -> perform(mobileRefresh(current, phone)),
                        () -> perform(mobileRefresh(current, phone)));

                assertThat(responses).extracting(MockHttpServletResponse::getStatus).containsExactly(200, 200);
                unused = token(responses.get(round % 2));
                token = token(responses.get(1 - round % 2));
                assertThat(token).isNotEqualTo(unused);
                // Exactly one of the two found the token not yet used.
                assertThat(count("ok")).isEqualTo(round);
                assertThat(count("grace")).isEqualTo(round);
            }

            assertRefreshes(token, phone);
            assertLoginAgain(perform(mobileRefresh(unused, phone)));
        }

        @Test
        @DisplayName("only one of two successors can be used")
        void twoSuccessors() throws Exception {
            for (int round = 1; round <= ROUNDS; round++) {
                String first = mobileLogin(phone);
                String second = assertRefreshes(first, phone);
                String third = assertRefreshes(first, phone);

                List<MockHttpServletResponse> responses = inParallel(
                        () -> perform(mobileRefresh(second, phone)),
                        () -> perform(mobileRefresh(third, phone)));

                assertThat(responses).extracting(MockHttpServletResponse::getStatus)
                        .containsExactlyInAnyOrder(200, 401);
                assertThat(count("superseded")).isEqualTo(round);
                assertNoSessions();
            }
        }

        @Test
        @DisplayName("ending all sessions waits for a mobile refresh in progress and deletes its new token too")
        void refreshAndPasswordReset() throws Exception {
            String token = mobileLogin(phone);

            whileNotCommitted(
                    () -> assertThat(mobileSessions.refresh(token, phone, Optional.empty()))
                            .isInstanceOf(RefreshOutcome.Issued.class),
                    () -> endAllSessions());

            assertNoSessions();
        }

        @Test
        @DisplayName("ending all sessions waits for a browser refresh in progress and deletes its new token too")
        void webRefreshAndPasswordReset() throws Exception {
            String cookie = webLogin();

            whileNotCommitted(
                    () -> refreshTokenService.rotateRefreshToken(
                            refreshTokenService.findByToken(cookie).orElseThrow()),
                    () -> endAllSessions());

            assertNoSessions();
        }

        @Test
        @DisplayName("a browser refresh waits for a password reset in progress and then has no session")
        void passwordResetAndWebRefresh() throws Exception {
            String cookie = webLogin();

            MockHttpServletResponse response = whileNotCommitted(
                    MobileSessionTest.this::resetPassword,
                    () -> perform(post("/api/v1/auth/refresh").cookie(cookie(cookie))));

            assertThat(response.getContentAsString()).doesNotContain("accessToken");
            assertNoSessions();
        }

        @Test
        @DisplayName("a browser login waits for another one in progress and replaces its session")
        void webLoginInProgress() throws Exception {
            MockHttpServletResponse second = whileNotCommitted(
                    () -> refreshTokenService.createRefreshToken(user.getUserId(), "203.0.113.7"),
                    () -> perform(login()));

            assertThat(onlyRow().getToken()).isEqualTo(second.getCookie("refresh_token").getValue());
        }

        @Test
        @DisplayName("two browser logins leave one browser session")
        void twoWebLogins() throws Exception {
            String onPhone = mobileLogin(phone);
            for (int round = 0; round < ROUNDS; round++) {
                List<String> cookies = inParallel(
                        MobileSessionTest.this::webLogin, MobileSessionTest.this::webLogin);

                List<String> browserSessions = refreshTokens.findAll().stream()
                        .filter(row -> row.getClientType() == null).map(RefreshToken::getToken).toList();
                assertThat(browserSessions).hasSize(1);
                assertThat(cookies).containsAll(browserSessions);
            }
            assertRefreshes(onPhone, phone);
        }

        @Test
        @DisplayName("a refresh does not survive an earlier token that comes back")
        void refreshAndReplay() throws Exception {
            for (int round = 0; round < ROUNDS; round++) {
                String first = mobileLogin(phone);
                String third = assertRefreshes(assertRefreshes(first, phone), phone);

                inParallel(
                        () -> perform(mobileRefresh(third, phone)),
                        () -> perform(mobileRefresh(first, phone)));

                assertNoSessions();
            }
        }

        @Test
        @DisplayName("logins of two new devices stay within the limit")
        void twoNewDevices() throws Exception {
            for (int i = 0; i < MAX_DEVICES - 1; i++) {
                mobileLogin(UUID.randomUUID().toString());
            }
            for (int round = 0; round < ROUNDS; round++) {
                inParallel(
                        () -> mobileLogin(UUID.randomUUID().toString()),
                        () -> mobileLogin(UUID.randomUUID().toString()));

                assertThat(refreshTokens.findMobileDeviceIdsByLastUse(user)).hasSize(MAX_DEVICES);
            }
        }

        private Void endAllSessions() {
            refreshTokenService.revokeAllForUser(user);
            return null;
        }

        private <T> List<T> inParallel(Callable<T> one, Callable<T> two) throws Exception {
            CyclicBarrier start = new CyclicBarrier(2);
            ExecutorService executor = Executors.newFixedThreadPool(2);
            try {
                List<Future<T>> futures = new ArrayList<>();
                for (Callable<T> task : List.of(one, two)) {
                    futures.add(executor.submit(() -> {
                        start.await(5, TimeUnit.SECONDS);
                        return task.call();
                    }));
                }
                List<T> results = new ArrayList<>();
                for (Future<T> future : futures) {
                    results.add(future.get(20, TimeUnit.SECONDS));
                }
                return results;
            } finally {
                executor.shutdownNow();
            }
        }
    }

    @Nested
    @DisplayName("the refresh limit of a session")
    class SessionLimit {

        private final Duration wait = Duration.ofMillis(41_200);

        /** Every session may refresh this often; each request after that is over its limit. */
        private void budget(int refreshes) {
            Map<UUID, Integer> used = new ConcurrentHashMap<>();
            when(refreshLimiter.acquireForSession(any())).thenAnswer(call ->
                    used.merge(call.getArgument(0), 1, Integer::sum) > refreshes ? Optional.of(wait) : Optional.empty());
        }

        private void overLimit(boolean over) {
            when(refreshLimiter.acquireForSession(any())).thenReturn(over ? Optional.of(wait) : Optional.empty());
        }

        @Test
        @DisplayName("a token used for the first time waits and changes nothing")
        void unusedToken() throws Exception {
            String token = mobileLogin(phone);
            List<String> before = rows();
            overLimit(true);

            assertLimited(perform(mobileRefresh(token, phone)));

            assertThat(rows()).isEqualTo(before);
            assertThat(count("limited")).isEqualTo(1);
            assertThat(count("ok")).isZero();
            overLimit(false);
            assertRefreshes(token, phone);
            assertThat(count("ok")).isEqualTo(1);
        }

        @Test
        @DisplayName("a token repeated within 30 seconds waits and changes nothing")
        void repeatedWithinGraceTime() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            List<String> before = rows();
            overLimit(true);

            assertLimited(perform(mobileRefresh(first, phone)));

            assertThat(rows()).isEqualTo(before);
            assertThat(count("grace")).isZero();
            overLimit(false);
            assertRefreshes(first, phone);
            assertThat(count("grace")).isEqualTo(1);
            assertRefreshes(second, phone);
        }

        @Test
        @DisplayName("a token repeated after a lost answer waits and keeps its successors")
        void repeatedAfterLostAnswer() throws Exception {
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            clock.advance(Duration.ofHours(1));
            List<String> before = rows();
            overLimit(true);

            assertLimited(perform(mobileRefresh(first, phone)));

            assertThat(rows()).isEqualTo(before);
            assertThat(count("recovered")).isZero();
            overLimit(false);
            assertRefreshes(first, phone);
            assertThat(count("recovered")).isEqualTo(1);
            assertLoginAgain(perform(mobileRefresh(second, phone)));
            assertThat(count("superseded")).isEqualTo(1);
        }

        @Test
        @DisplayName("another holder uses up the limit, and the replay of the token still ends the session")
        void replayAfterAnotherHolderUsedTheLimit() throws Exception {
            budget(3);
            String first = mobileLogin(phone);
            String held = first;
            for (int i = 0; i < 3; i++) {
                held = assertRefreshes(held, phone);
            }
            assertLimited(perform(mobileRefresh(held, phone)));

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertThat(count("replay")).isEqualTo(1);
            assertNoSessions();
            assertLoginAgain(perform(mobileRefresh(held, phone)));
        }

        @Test
        @DisplayName("another holder uses up the limit, and a replaced token still ends the session")
        void supersededAfterAnotherHolderUsedTheLimit() throws Exception {
            budget(3);
            String first = mobileLogin(phone);
            String kept = assertRefreshes(first, phone);
            String held = assertRefreshes(first, phone);
            held = assertRefreshes(held, phone);
            assertLimited(perform(mobileRefresh(held, phone)));

            assertLoginAgain(perform(mobileRefresh(kept, phone)));

            assertThat(count("superseded")).isEqualTo(1);
            assertNoSessions();
        }

        @Test
        @DisplayName("a token from another device ends the session over the limit")
        void otherDeviceOverLimit() throws Exception {
            String token = mobileLogin(phone);
            UUID session = onlyRow().getFamilyId();
            overLimit(true);

            assertLoginAgain(perform(mobileRefresh(token, tablet)));

            verify(refreshLimiter, atLeastOnce()).acquireForSession(session);
            assertThat(count("device_mismatch")).isEqualTo(1);
            assertThat(count("limited")).isZero();
            assertNoSessions();
        }

        @Test
        @DisplayName("an expired token and a disabled account are answered over the limit as below it")
        void expiredAndDisabledOverLimit() throws Exception {
            String old = mobileLogin(tablet);
            String token = mobileLogin(phone);
            overLimit(true);
            clock.advance(LIFETIME);

            assertLoginAgain(perform(mobileRefresh(old, tablet)));
            assertThat(count("expired")).isEqualTo(1);

            clock.advance(Duration.ofDays(-1));
            users.updateUserStatus(user.getUserId(), false);
            assertLoginAgain(perform(mobileRefresh(token, phone)));
            assertThat(count("disabled")).isEqualTo(1);
            assertThat(refreshTokens.findMobileDeviceIdsByLastUse(user)).containsExactly(tablet);
            assertThat(count("limited")).isZero();
        }

        private void assertLimited(MockHttpServletResponse response) throws Exception {
            assertThat(response.getStatus()).isEqualTo(429);
            assertNoStoreAndNoCookie(response);
            assertThat(response.getHeader("Retry-After")).isEqualTo("42");
            assertThat(response.getContentAsString()).isEqualTo(TOO_MANY);
        }

        /** Every column that a refresh can change, one line per row. */
        private List<String> rows() {
            return refreshTokens.findAll().stream()
                    .sorted(Comparator.comparing(RefreshToken::getId))
                    .map(row -> String.join(" ", String.valueOf(row.getId()), row.getToken(),
                            String.valueOf(row.getFamilyId()), String.valueOf(row.getParentId()),
                            String.valueOf(row.getRotatedAt()), String.valueOf(row.getSupersededAt()),
                            String.valueOf(row.getExpiryDate()), row.getDeviceId()))
                    .toList();
        }
    }

    @Nested
    @DisplayName("push registrations")
    class PushRegistrations {

        private static final Duration SETTLE = Duration.ofMillis(300);

        @Test
        @DisplayName("a logout removes that phone's registration")
        void logout() throws Exception {
            String token = mobileLogin(phone);
            mobileLogin(tablet);

            perform(mobileLogout(token));

            assertRemoved(phone);
        }

        @Test
        @DisplayName("a replayed token removes that phone's registration")
        void replay() throws Exception {
            String first = mobileLogin(phone);
            assertRefreshes(assertRefreshes(first, phone), phone);

            assertLoginAgain(perform(mobileRefresh(first, phone)));

            assertRemoved(phone);
        }

        @Test
        @DisplayName("a token from another device removes the registration of the session's phone")
        void otherDevice() throws Exception {
            String token = mobileLogin(phone);

            assertLoginAgain(perform(mobileRefresh(token, tablet)));

            assertRemoved(phone);
        }

        @Test
        @DisplayName("a replaced token removes that phone's registration")
        void superseded() throws Exception {
            String first = mobileLogin(phone);
            String replaced = assertRefreshes(first, phone);
            assertRefreshes(assertRefreshes(first, phone), phone);

            assertLoginAgain(perform(mobileRefresh(replaced, phone)));

            assertRemoved(phone);
        }

        @Test
        @DisplayName("a device beyond the limit removes the registration of the phone it replaces, and only that one")
        void deviceLimit() throws Exception {
            List<String> devices = new ArrayList<>();
            for (int i = 0; i < MAX_DEVICES; i++) {
                clock.advance(Duration.ofMinutes(1));
                devices.add(UUID.randomUUID().toString());
                mobileLogin(devices.get(i));
            }
            assertNoRemoval();

            mobileLogin(phone);

            assertRemoved(devices.get(0));
        }

        @Test
        @DisplayName("a password reset removes the registrations of all phones")
        void passwordReset() throws Exception {
            mobileLogin(phone);
            mobileLogin(tablet);

            resetPassword();

            assertRemovedAll();
        }

        @Test
        @DisplayName("a password change removes the registrations of all phones")
        void passwordChange() throws Exception {
            mobileLogin(phone);

            changePassword();

            assertRemovedAll();
        }

        @Test
        @DisplayName("a refresh of a disabled account removes the registrations of all phones")
        void disabledAccount() throws Exception {
            String token = mobileLogin(phone);
            users.updateUserStatus(user.getUserId(), false);

            assertLoginAgain(perform(mobileRefresh(token, phone)));

            assertRemovedAll();
        }

        @Test
        @DisplayName("logins, refreshes, waiting requests and unknown tokens remove nothing")
        void noRemoval() throws Exception {
            String onTablet = mobileLogin(tablet);
            String first = mobileLogin(phone);
            String second = assertRefreshes(first, phone);
            assertRefreshes(first, phone);
            clock.advance(Duration.ofHours(1));
            String recovered = assertRefreshes(first, phone);
            when(refreshLimiter.acquireForSession(any())).thenReturn(Optional.of(Duration.ofSeconds(1)));
            assertThat(perform(mobileRefresh(recovered, phone)).getStatus()).isEqualTo(429);
            when(refreshLimiter.acquireForSession(any())).thenReturn(Optional.empty());
            mobileLogin(phone);
            webLogin();
            perform(mobileLogout("unknown"));
            assertLoginAgain(perform(mobileRefresh(second, phone)));
            clock.advance(LIFETIME);
            assertLoginAgain(perform(mobileRefresh(onTablet, tablet)));
            assertThat(count("expired")).isEqualTo(1);

            assertNoRemoval();
        }

        @Test
        @DisplayName("names the instant of the commit as registeredBefore, also in the retry")
        void registeredBeforeIsTheCommit() throws Exception {
            mobileLogin(phone);
            NOTIFICATION.answer(503);
            Instant committedAt = transactions.execute(status -> {
                refreshTokenService.revokeAllForUser(user);
                clock.advance(Duration.ofSeconds(5));
                return clock.instant();
            });
            clock.advance(Duration.ofHours(1));

            StubNotificationServer.await(() -> callsForUser().size() == 2, Duration.ofSeconds(10));
            assertThat(callsForUser()).extracting(Call::query)
                    .containsExactly(registeredBefore(committedAt), registeredBefore(committedAt));
        }

        @Test
        @DisplayName("answers stay the same while notification-service fails")
        void notificationFails() throws Exception {
            double devicesBefore = failed("device");
            double usersBefore = failed("user");
            NOTIFICATION.answer(503);
            String cookie = webLogin();
            String onTablet = mobileLogin(tablet);
            String token = mobileLogin(phone);
            String first = assertRefreshes(token, phone);
            assertRefreshes(first, phone);

            assertLoginAgain(perform(mobileRefresh(token, phone)));
            assertLoggedOut(perform(mobileLogout(onTablet)));
            webRefresh(cookie);
            resetPassword();
            changePassword();

            StubNotificationServer.await(() -> failed("device") - devicesBefore == 2
                    && failed("user") - usersBefore == 2, Duration.ofSeconds(10));
            assertThat(callsForUser()).hasSize(2 * 4);
        }

        @Test
        @DisplayName("answers do not wait for notification-service")
        void notificationHangs() throws Exception {
            NOTIFICATION.delay(Duration.ofMillis(1500));
            String onTablet = mobileLogin(tablet);
            String token = mobileLogin(phone);
            assertRefreshes(assertRefreshes(token, phone), phone);

            long start = System.nanoTime();
            assertLoggedOut(perform(mobileLogout(onTablet)));
            assertLoginAgain(perform(mobileRefresh(token, phone)));
            resetPassword();

            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(1));
            assertThat(NOTIFICATION.awaitCalls(3)).isNotEmpty();
        }

        private double failed(String scope) {
            return meters.get("auth.push.cleanup").tag("scope", scope).tag("result", "failed").counter().count();
        }

        private void changePassword() {
            when(passwordEncoder.matches(anyString(), anyString())).thenReturn(true);
            ChangePasswordDTO change = new ChangePasswordDTO();
            change.setCurrentPassword("Str0ng@Pass");
            change.setNewPassword("N3w@Password");
            assertThat(userService.changePassword(user.getUserId(), change)).containsEntry("statusCode", 200);
        }

        private MockHttpServletRequestBuilder mobileLogout(String token) {
            return mobile(post("/api/v1/auth/logout"), phone)
                    .contentType(MediaType.APPLICATION_JSON).content(tokenBody(token));
        }

        private void assertLoggedOut(MockHttpServletResponse response) throws Exception {
            assertThat(response.getStatus()).isEqualTo(200);
            assertNoStoreAndNoCookie(response);
            assertThat(response.getContentAsString()).isEqualTo("{\"message\":\"Logout successful\"}");
        }

        private void assertRemoved(String deviceId) {
            assertSingleCall("/api/notifications/internal/push/users/" + user.getUserId() + "/installations/"
                    + deviceId);
        }

        private void assertRemovedAll() {
            assertSingleCall("/api/notifications/internal/push/users/" + user.getUserId() + "/installations");
        }

        private void assertSingleCall(String path) {
            StubNotificationServer.await(() -> !callsForUser().isEmpty(), Duration.ofSeconds(10));
            sleep(SETTLE);
            List<Call> calls = callsForUser();
            assertThat(calls).extracting(Call::method, Call::path).containsExactly(tuple("DELETE", path));
            assertThat(calls.get(0).query()).isEqualTo(registeredBefore(clock.instant()));
            Claims claims = calls.get(0).claims();
            assertThat(claims.get("scope")).isEqualTo("internal");
            Object audience = claims.get("aud");
            assertThat(audience instanceof Collection<?> values ? List.copyOf(values) : List.of(audience))
                    .contains("notification-service");
            assertThat(claims.getExpiration()).isInTheFuture();
        }

        private String registeredBefore(Instant instant) {
            return "registeredBefore=" + instant.toEpochMilli();
        }

        private void assertNoRemoval() {
            sleep(SETTLE);
            assertThat(callsForUser()).isEmpty();
        }

        /** Requests about the user of this test; requests that earlier tests left behind name other users. */
        private List<Call> callsForUser() {
            return NOTIFICATION.calls().stream()
                    .filter(call -> call.path().contains("/users/" + user.getUserId() + "/"))
                    .toList();
        }

        private void sleep(Duration time) {
            try {
                Thread.sleep(time.toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Test
    @DisplayName("tokens never appear in the log; a revoked session is logged with its user and family")
    void logging() throws Exception {
        CapturingAppender appender = new CapturingAppender();
        Logger root = (Logger) LogManager.getRootLogger();
        Logger own = (Logger) LogManager.getLogger("com.iotmining.services.auth");
        Level previous = own.getLevel();
        appender.start();
        Configurator.setLevel(own, Level.TRACE);
        root.addAppender(appender);
        own.addAppender(appender);
        List<String> secrets = new ArrayList<>();
        String family;
        String secondFamily;
        try {
            MockHttpServletResponse login = perform(mobile(login(), phone));
            secrets.add(body(login).get("data").get("accessToken").asText());
            String first = token(login);
            family = onlyRow().getFamilyId().toString();
            String second = assertRefreshes(first, phone);
            secrets.add(assertRefreshes(second, phone));
            assertLoginAgain(perform(mobileRefresh(first, phone)));

            String third = mobileLogin(phone);
            secondFamily = onlyRow().getFamilyId().toString();
            assertLoginAgain(perform(mobileRefresh(third, tablet)));
            String fourth = mobileLogin(phone);
            secrets.add(onlyRow().getToken());
            perform(mobile(post("/api/v1/auth/logout"), phone)
                    .contentType(MediaType.APPLICATION_JSON).content(tokenBody(fourth)));
            secrets.addAll(List.of(first, second, third, fourth));
        } finally {
            own.removeAppender(appender);
            root.removeAppender(appender);
            Configurator.setLevel(own, previous);
        }

        String log = String.join("\n", appender.messages);
        assertThat(log).contains("Login attempt for user: john.doe");
        assertThat(log).contains("Mobile session revoked (REPLAY) for user " + user.getUserId()
                + " (family " + family + ")");
        assertThat(log).contains("Mobile session revoked (DEVICE_MISMATCH) for user " + user.getUserId()
                + " (family " + secondFamily + ")");
        assertThat(log).doesNotContain(secrets);
    }

    private static class CapturingAppender extends AbstractAppender {
        private final List<String> messages = new CopyOnWriteArrayList<>();

        CapturingAppender() {
            super("capture", null, null, true, Property.EMPTY_ARRAY);
        }

        @Override
        public void append(LogEvent event) {
            messages.add(event.getMessage().getFormattedMessage() + " " + event.getThrown());
        }
    }

    // ---------------------------------------------------------------- requests

    private MockHttpServletResponse perform(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse();
    }

    private static MockHttpServletRequestBuilder from(String remoteAddress, MockHttpServletRequestBuilder request) {
        return request.with(servletRequest -> {
            servletRequest.setRemoteAddr(remoteAddress);
            return servletRequest;
        });
    }

    private static MockHttpServletRequestBuilder mobile(MockHttpServletRequestBuilder request, String deviceId) {
        return request.header("X-Client", "mobile").header("X-Device-Id", deviceId);
    }

    private static MockHttpServletRequestBuilder login() {
        return post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"john.doe\",\"password\":\"Str0ng@Pass\"}");
    }

    private MockHttpServletRequestBuilder verifyMfa(String code) {
        return post("/api/v1/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"identifier\":\"" + user.getEmail() + "\",\"otp\":\"" + code + "\"}");
    }

    private static MockHttpServletRequestBuilder mobileRefresh(String token, String deviceId) {
        return mobile(post("/api/v1/auth/refresh"), deviceId)
                .contentType(MediaType.APPLICATION_JSON).content(tokenBody(token));
    }

    private static String tokenBody(String token) {
        return "{\"refreshToken\":\"" + token + "\"}";
    }

    private static Cookie cookie(String value) {
        return new Cookie("refresh_token", value);
    }

    private String mobileLogin(String deviceId) throws Exception {
        MockHttpServletResponse response = perform(mobile(login(), deviceId));
        assertThat(response.getStatus()).isEqualTo(200);
        return token(response);
    }

    /** Returns the successor. */
    private String assertRefreshes(String token, String deviceId) throws Exception {
        MockHttpServletResponse response = perform(mobileRefresh(token, deviceId));
        assertThat(response.getStatus()).isEqualTo(200);
        return token(response);
    }

    private String webLogin() throws Exception {
        MockHttpServletResponse response = perform(login());
        assertThat(body(response).get("data").has("refreshToken")).isFalse();
        return response.getCookie("refresh_token").getValue();
    }

    private String webRefresh(String cookie) throws Exception {
        MockHttpServletResponse response = perform(post("/api/v1/auth/refresh").cookie(cookie(cookie)));
        JsonNode body = body(response);
        assertThat(fieldNames(body)).containsExactly("accessToken");
        assertThat(claims(body.get("accessToken").asText())).doesNotContainKeys("client", "did");
        return response.getCookie("refresh_token").getValue();
    }

    private void enableMfa() {
        user.setMfaEnabled(true);
        user = users.save(user);
    }

    private void resetPassword() {
        otpStore.saveNew(OtpStore.PURPOSE_PASSWORD_RESET, user.getEmail(), CODE, Map.of(), Duration.ofMinutes(15));
        PasswordResetConfirmDTO reset = new PasswordResetConfirmDTO();
        reset.setIdentifier(user.getEmail());
        reset.setOtp(CODE);
        reset.setNewPassword("N3w@Password");
        assertThat(userService.confirmPasswordReset(reset)).containsEntry("statusCode", 200);
    }

    /**
     * Makes a change, starts a second task before the change is committed,
     * checks that the task waits, then commits and returns the task's result.
     */
    private <T> T whileNotCommitted(Runnable change, Callable<T> task) throws Exception {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            Future<T> result = transactions.execute(notYetCommitted -> {
                change.run();
                refreshTokens.flush();
                Future<T> started = executor.submit(task);
                assertThatThrownBy(() -> started.get(300, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
                return started;
            });
            return result.get(20, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
        }
    }

    // -------------------------------------------------------------- assertions

    private void assertBadRequest(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(400);
        assertNoStoreAndNoCookie(response);
        JsonNode body = body(response);
        assertThat(fieldNames(body)).containsExactly("statusCode", "message");
        assertThat(body.get("statusCode").asInt()).isEqualTo(400);
        assertThat(body.get("message").asText()).isNotBlank();
    }

    private static void assertLoginAgain(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(401);
        assertNoStoreAndNoCookie(response);
        assertThat(response.getContentAsString()).isEqualTo(LOGIN_AGAIN);
    }

    private static void assertNoStoreAndNoCookie(MockHttpServletResponse response) {
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getHeaders("Set-Cookie")).isEmpty();
    }

    private void assertMobileAccessToken(String accessToken, String deviceId) {
        assertThat(claims(accessToken))
                .containsEntry("client", "mobile")
                .containsEntry("did", deviceId)
                .containsEntry("sub", "john.doe")
                .containsEntry("userId", user.getUserId().toString())
                .containsEntry("tenantId", user.getTenantId().toString())
                .containsEntry("role", List.of("ROLE_USER"));
    }

    /** Refreshes with this result since the test started. */
    private double count(String result) {
        return meters.get("auth.mobile.refresh").tag("result", result).counter().count() - countsAtStart.get(result);
    }

    // ------------------------------------------------------------------- state

    private User saveUser(String username, Role role) {
        User newUser = TestDataFactory.user(username);
        newUser.setUserId(null);
        newUser.setRoles(new HashSet<>(Set.of(role)));
        return users.save(newUser);
    }

    private void signInAs(User account) {
        when(authenticationManager.authenticate(any())).thenAnswer(invocation ->
                new UsernamePasswordAuthenticationToken(
                        new UserPrincipal(users.findById(account.getUserId()).orElseThrow()), null, List.of()));
    }

    private void assertNoSessions() {
        assertThat(refreshTokens.count()).isZero();
    }

    private RefreshToken onlyRow() {
        List<RefreshToken> rows = refreshTokens.findAll();
        assertThat(rows.size()).isEqualTo(1);
        return rows.get(0);
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    /** From a login or a refresh response. */
    private String token(MockHttpServletResponse response) throws Exception {
        JsonNode body = body(response);
        return (body.has("data") ? body.get("data") : body).get("refreshToken").asText();
    }

    private static Claims claims(String accessToken) {
        return JwtTokenProvider.extractAllClaims(accessToken);
    }

    private static List<String> fieldNames(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }
}
