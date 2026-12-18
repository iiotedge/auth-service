package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.clients.NotificationClient;
import com.iotmining.services.auth.clients.PushRegistrationCleanup;
import com.iotmining.services.auth.configuration.MobileSessionProperties;
import com.iotmining.services.auth.configuration.PushCleanupProperties;
import com.iotmining.services.auth.entity.Role;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.exceptions.GlobalExceptionHandler;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.repository.RoleRepository;
import com.iotmining.services.auth.repository.UserRepository;
import com.iotmining.services.auth.security.UserPrincipal;
import com.iotmining.services.auth.services.MobileRefreshLimiter;
import com.iotmining.services.auth.services.MobileSessionService;
import com.iotmining.services.auth.services.OtpStore;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.services.UserLoginDataService;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.support.MutableClock;
import com.iotmining.services.auth.support.PersistenceTestConfig;
import com.iotmining.services.auth.support.StubNotificationServer;
import com.iotmining.services.auth.support.TestDataFactory;
import com.iotmining.services.auth.util.JwtTokenProvider;
import io.jsonwebtoken.Claims;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.persistence.EntityManagerFactory;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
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
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.servlet.handler.WebRequestHandlerInterceptorAdapter;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * The claims of every token this service signs.
 *
 * <p>User access tokens (web and mobile login, MFA and refresh, for every
 * issued role) always carry {@code exp} and never {@code scope}; internal
 * service tokens always carry {@code scope=internal}. Services that accept
 * both kinds tell them apart by {@code scope}, so both halves of the rule are
 * checked here. Controller, services and repositories are real; see
 * {@link PersistenceTestConfig}.</p>
 */
@SpringBootTest(
        classes = PersistenceTestConfig.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = "spring.config.name=auth-persistence-test")
@Import({AuthenticationController.class, MobileAuthHandler.class, UserService.class, RefreshTokenService.class,
        MobileSessionService.class, PushRegistrationCleanup.class, IssuedTokenClaimsTest.Beans.class})
@DisplayName("Claims of the tokens auth issues")
class IssuedTokenClaimsTest {

    private static final String CODE = "123456";
    private static final String PASSWORD = "Str0ng@Pass";
    private static final List<String> ROLES = List.of("ROLE_USER", "ROLE_ADMIN", "ROLE_MANAGER", "ROLE_SUPER_ADMIN");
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
            return new MobileSessionProperties(Duration.ofDays(30).toMillis(), 30_000, 10, 10, 300);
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
    @Autowired private RefreshTokenRepository refreshTokens;
    @Autowired private UserRepository users;
    @Autowired private RoleRepository roles;
    @Autowired private EntityManagerFactory entityManagerFactory;

    private final ObjectMapper json = new ObjectMapper();
    private final String deviceId = UUID.randomUUID().toString();
    private MockMvc mockMvc;
    private User user;

    enum Flow { WEB_LOGIN, WEB_MFA, WEB_REFRESH, MOBILE_LOGIN, MOBILE_MFA, MOBILE_REFRESH }

    @BeforeEach
    void setUp() {
        TestDataFactory.initJwtProvider();
        OpenEntityManagerInViewInterceptor openInView = new OpenEntityManagerInViewInterceptor();
        openInView.setEntityManagerFactory(entityManagerFactory);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(new WebRequestHandlerInterceptorAdapter(openInView))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
        when(restTemplate.postForEntity(anyString(), any(), eq(String.class))).thenReturn(ResponseEntity.ok(""));
        NOTIFICATION.reset();
    }

    @AfterEach
    void tearDown() {
        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
    }

    static Stream<Arguments> flowsAndRoles() {
        return ROLES.stream().flatMap(role -> Arrays.stream(Flow.values()).map(flow -> Arguments.of(flow, role)));
    }

    @ParameterizedTest(name = "{0} as {1}")
    @MethodSource("flowsAndRoles")
    @DisplayName("every access token carries exp and no scope")
    void accessTokenHasExpiryAndNoScope(Flow flow, String role) throws Exception {
        user = saveUser(role);
        signInAs(user);

        Claims claims = JwtTokenProvider.extractAllClaims(issue(flow));

        assertThat(claims).doesNotContainKey("scope").containsKeys("exp", "iat");
        assertThat(claims.getExpiration()).isInTheFuture();
        boolean superAdmin = role.equals("ROLE_SUPER_ADMIN");
        Duration lifetime = Duration.ofMinutes(superAdmin
                ? TestDataFactory.DEFAULT_ADMIN_EXPIRATION_MIN
                : TestDataFactory.DEFAULT_EXPIRATION_MIN);
        assertThat(Duration.between(claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant()))
                .isEqualTo(lifetime);
        assertThat(claims)
                .containsEntry("sub", user.getUsername())
                .containsEntry("userId", user.getUserId().toString())
                .containsEntry("role", List.of(role))
                .containsEntry("superAdmin", superAdmin);
    }

    /** Audience {@code null}: the overload without one, which addresses notification. */
    static Stream<Arguments> internalTokens() {
        return Stream.of(
                Arguments.of("OTP send (default audience)", null, 5),
                Arguments.of("tenant create and rollback", "tenant-management-service", 5),
                Arguments.of("push cleanup", "notification-service", 5),
                Arguments.of("longer lifetime, default audience", null, 10),
                Arguments.of("longer lifetime", "tenant-management-service", 10));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("internalTokens")
    @DisplayName("every internal token carries scope=internal, its audience and exp")
    void internalTokenHasScope(String name, String audience, int ttlMinutes) {
        String subject = UUID.randomUUID().toString();
        String token = audience == null
                ? JwtTokenProvider.issueInternalToken("auth-service", subject, ttlMinutes)
                : JwtTokenProvider.issueInternalToken("auth-service", subject, audience, ttlMinutes);

        Claims claims = JwtTokenProvider.extractAllClaims(token);

        assertThat(claims).containsEntry("scope", "internal").containsKeys("exp", "iat");
        assertThat(claims.getAudience()).containsExactly(audience == null ? "notification-service" : audience);
        assertThat(claims.getIssuer()).isEqualTo("auth-service");
        assertThat(claims.getSubject()).isEqualTo("internal-" + subject);
        assertThat(Duration.between(claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant()))
                .isEqualTo(Duration.ofMinutes(ttlMinutes));
    }

    /**
     * The tests above cover the two token builders in JwtTokenProvider. A
     * builder anywhere else would be outside them, so there must not be one.
     */
    @Test
    @DisplayName("JwtTokenProvider holds the only token builders")
    void onlyJwtTokenProviderBuildsTokens() throws IOException {
        Path sources = Path.of("src", "main", "java");
        assertThat(sources).isDirectory();
        Map<Path, Long> builders = new ConcurrentHashMap<>();
        try (Stream<Path> files = Files.walk(sources)) {
            files.filter(file -> file.toString().endsWith(".java")).forEach(file -> {
                long count = countBuilders(file);
                if (count > 0) {
                    builders.put(sources.relativize(file), count);
                }
            });
        }

        assertThat(builders).containsOnly(
                Map.entry(Path.of("com", "iotmining", "services", "auth", "util", "JwtTokenProvider.java"), 2L));
    }

    private static long countBuilders(Path file) {
        try {
            String source = Files.readString(file);
            return source.split("Jwts\\s*\\.\\s*builder\\s*\\(", -1).length - 1L;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ flows

    private String issue(Flow flow) throws Exception {
        return switch (flow) {
            case WEB_LOGIN -> accessToken(perform(login()));
            case WEB_MFA -> {
                enableMfa();
                assertMfaChallenge(perform(login()));
                yield accessToken(perform(verifyMfa()));
            }
            case WEB_REFRESH -> {
                MockHttpServletResponse login = perform(login());
                assertThat(login.getStatus()).isEqualTo(200);
                Cookie cookie = new Cookie("refresh_token", login.getCookie("refresh_token").getValue());
                yield accessToken(perform(post("/api/v1/auth/refresh").cookie(cookie)));
            }
            case MOBILE_LOGIN -> accessToken(perform(mobile(login())));
            case MOBILE_MFA -> {
                enableMfa();
                assertMfaChallenge(perform(mobile(login())));
                yield accessToken(perform(mobile(verifyMfa())));
            }
            case MOBILE_REFRESH -> {
                MockHttpServletResponse login = perform(mobile(login()));
                assertThat(login.getStatus()).isEqualTo(200);
                String refreshToken = body(login).get("data").get("refreshToken").asText();
                yield accessToken(perform(mobile(post("/api/v1/auth/refresh"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\"}")));
            }
        };
    }

    private MockHttpServletResponse perform(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse();
    }

    private MockHttpServletRequestBuilder mobile(MockHttpServletRequestBuilder request) {
        return request.header("X-Client", "mobile").header("X-Device-Id", deviceId);
    }

    private MockHttpServletRequestBuilder login() {
        return post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + user.getUsername() + "\",\"password\":\"" + PASSWORD + "\"}");
    }

    private MockHttpServletRequestBuilder verifyMfa() {
        return post("/api/v1/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"identifier\":\"" + user.getEmail() + "\",\"otp\":\"" + CODE + "\"}");
    }

    private void assertMfaChallenge(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(200);
        JsonNode body = body(response);
        assertThat(body.get("mfaRequired").asBoolean()).isTrue();
        assertThat(body.has("data")).isFalse();
    }

    /** From the {@code data} of a login or the body of a refresh. */
    private String accessToken(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(200);
        JsonNode body = body(response);
        JsonNode holder = body.has("data") ? body.get("data") : body;
        assertThat(holder.hasNonNull("accessToken")).isTrue();
        return holder.get("accessToken").asText();
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    // ------------------------------------------------------------------ state

    private User saveUser(String role) {
        User newUser = TestDataFactory.user("token.claims");
        newUser.setUserId(null);
        newUser.setRoles(new HashSet<>(Set.of(roles.save(new Role(role)))));
        return users.save(newUser);
    }

    private void signInAs(User account) {
        when(authenticationManager.authenticate(any())).thenAnswer(invocation ->
                new UsernamePasswordAuthenticationToken(
                        new UserPrincipal(users.findById(account.getUserId()).orElseThrow()), null, List.of()));
    }

    private void enableMfa() {
        user.setMfaEnabled(true);
        user = users.save(user);
    }
}
