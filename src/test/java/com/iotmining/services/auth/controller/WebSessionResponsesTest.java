package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.clients.NotificationClient;
import com.iotmining.services.auth.entity.RefreshToken;
import com.iotmining.services.auth.entity.Role;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.exceptions.GlobalExceptionHandler;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.repository.RoleRepository;
import com.iotmining.services.auth.repository.UserRepository;
import com.iotmining.services.auth.security.UserPrincipal;
import com.iotmining.services.auth.services.OtpStore;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.services.UserLoginDataService;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.support.PersistenceTestConfig;
import com.iotmining.services.auth.support.TestDataFactory;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.client.RestTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * The exact responses a browser gets from login, MFA verification, refresh
 * and logout: status, header names, cookie attributes and body text. The
 * services and repositories are real; only the collaborators outside this
 * service are stubbed.
 */
@SpringBootTest(
        classes = PersistenceTestConfig.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = "spring.config.name=auth-persistence-test")
@Import({UserService.class, RefreshTokenService.class, WebSessionResponsesTest.Json.class})
@DisplayName("Browser session responses")
class WebSessionResponsesTest {

    private static final String UUID_PATTERN = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    private static final String JWT_PATTERN = "[\\w-]+\\.[\\w-]+\\.[\\w-]+";
    private static final Pattern SESSION_COOKIE = Pattern.compile("refresh_token=(" + UUID_PATTERN + ");"
            + " Path=/api/v1/auth; Max-Age=(\\d+); Expires=[^;]+ GMT; Secure; HttpOnly; SameSite=Strict");
    private static final String CLEARED_COOKIE = "refresh_token=; Path=/api/v1/auth; Max-Age=0;"
            + " Expires=Thu, 1 Jan 1970 00:00:00 GMT; Secure; HttpOnly; SameSite=Strict";
    private static final Pattern LOGIN_BODY = Pattern.compile("\\{\"data\":\\{\"accessToken\":\"(" + JWT_PATTERN
            + ")\",\"isAccountActive\":true\\},\"message\":\"Login successful\",\"statusCode\":200\\}");
    private static final Pattern REFRESH_BODY = Pattern.compile("\\{\"accessToken\":\"(" + JWT_PATTERN + ")\"\\}");

    @TestConfiguration
    static class Json {
        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }
    }

    @MockitoBean private AuthenticationManager authenticationManager;
    @MockitoBean private UserLoginDataService userLoginDataService;
    @MockitoBean private PasswordEncoder passwordEncoder;
    @MockitoBean private RestTemplate restTemplate;
    @MockitoBean private NotificationClient notificationClient;
    @MockitoBean private StringRedisTemplate redis;
    @MockitoBean private OtpStore otpStore;

    @Autowired private UserService userService;
    @Autowired private RefreshTokenService refreshTokenService;
    @Autowired private RefreshTokenRepository refreshTokens;
    @Autowired private UserRepository users;
    @Autowired private RoleRepository roles;

    private MockMvc mockMvc;
    private User user;

    @BeforeEach
    void setUp() {
        TestDataFactory.initJwtProvider();
        mockMvc = MockMvcBuilders
                .standaloneSetup(new AuthenticationController(userService, refreshTokenService))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();

        User newUser = TestDataFactory.user("john.doe");
        newUser.setUserId(null);
        newUser.setRoles(new HashSet<>(Set.of(roles.save(new Role("ROLE_USER")))));
        user = users.save(newUser);

        when(authenticationManager.authenticate(any())).thenAnswer(invocation ->
                new UsernamePasswordAuthenticationToken(
                        new UserPrincipal(users.findById(user.getUserId()).orElseThrow()), null, List.of()));
    }

    @AfterEach
    void tearDown() {
        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
    }

    @Nested
    @DisplayName("POST /login")
    class Login {

        @Test
        @DisplayName("answers with the access token in the body and the refresh token in the cookie")
        void success() throws Exception {
            MockHttpServletResponse response = perform(login());

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getHeaderNames()).containsExactlyInAnyOrder("Set-Cookie", "Content-Type");
            assertThat(response.getContentType()).isEqualTo("application/json");
            assertWebAccessToken(group(LOGIN_BODY, response.getContentAsString()));
            assertSessionCookie(response);
        }

        @Test
        @DisplayName("ignores client and device headers that do not select another mode")
        void unrelatedHeaders() throws Exception {
            MockHttpServletResponse response = perform(login()
                    .header("X-Client", "web")
                    .header("X-Device-Id", UUID.randomUUID().toString()));

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getHeaderNames()).containsExactlyInAnyOrder("Set-Cookie", "Content-Type");
            assertWebAccessToken(group(LOGIN_BODY, response.getContentAsString()));
            assertSessionCookie(response);
        }

        @Test
        @DisplayName("ends the browser session that was open before")
        void replacesPreviousSession() throws Exception {
            String first = assertSessionCookie(perform(login()));
            String second = assertSessionCookie(perform(login()));

            assertThat(refreshTokens.findAll()).extracting(RefreshToken::getToken)
                    .containsExactly(second)
                    .doesNotContain(first);
        }

        @Test
        @DisplayName("answers wrong credentials with 401 and no cookie")
        void badCredentials() throws Exception {
            when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("no"));

            MockHttpServletResponse response = perform(login());

            assertThat(response.getStatus()).isEqualTo(401);
            assertThat(response.getHeaderNames()).containsExactly("Content-Type");
            assertThat(response.getContentAsString())
                    .isEqualTo("{\"message\":\"Invalid username or password\",\"statusCode\":401}");
        }

        @Test
        @DisplayName("asks for the second factor without any token")
        void mfaRequired() throws Exception {
            enableMfa();

            MockHttpServletResponse response = perform(login());

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getHeaderNames()).containsExactly("Content-Type");
            assertThat(response.getContentAsString()).isEqualTo("{\"identifier\":\"john.doe@iotmining.com\","
                    + "\"mfaRequired\":true,\"message\":\"MFA verification required\",\"statusCode\":200}");
        }
    }

    @Nested
    @DisplayName("POST /mfa/verify")
    class VerifyMfa {

        @Test
        @DisplayName("answers like a login without a second factor")
        void success() throws Exception {
            when(otpStore.verify(OtpStore.PURPOSE_LOGIN_MFA, user.getEmail(), "123456")).thenReturn(true);

            MockHttpServletResponse response = perform(verifyMfa("123456"));

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getHeaderNames()).containsExactlyInAnyOrder("Set-Cookie", "Content-Type");
            assertWebAccessToken(group(LOGIN_BODY, response.getContentAsString()));
            assertSessionCookie(response);
        }

        @Test
        @DisplayName("answers a wrong code with 400 and no cookie")
        void wrongCode() throws Exception {
            MockHttpServletResponse response = perform(verifyMfa("000000"));

            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(response.getHeaderNames()).containsExactly("Content-Type");
            assertThat(response.getContentAsString())
                    .isEqualTo("{\"message\":\"Invalid or expired code.\",\"statusCode\":400}");
        }
    }

    @Nested
    @DisplayName("POST /refresh")
    class Refresh {

        @Test
        @DisplayName("answers with a new access token and a new cookie")
        void success() throws Exception {
            String first = assertSessionCookie(perform(login()));

            MockHttpServletResponse response = perform(refresh(first));

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getHeaderNames()).containsExactlyInAnyOrder("Set-Cookie", "Content-Type");
            assertWebAccessToken(group(REFRESH_BODY, response.getContentAsString()));
            assertThat(assertSessionCookie(response)).isNotEqualTo(first);
        }

        @Test
        @DisplayName("never looks at the request body")
        void ignoresBody() throws Exception {
            String cookie = assertSessionCookie(perform(login()));

            MockHttpServletResponse json = perform(refresh(cookie)
                    .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"something\"}"));
            MockHttpServletResponse broken = perform(refresh(assertSessionCookie(json))
                    .contentType(MediaType.APPLICATION_JSON).content("{not json"));
            MockHttpServletResponse text = perform(refresh(assertSessionCookie(broken))
                    .contentType(MediaType.TEXT_PLAIN).content("hello"));

            for (MockHttpServletResponse response : List.of(json, broken, text)) {
                assertThat(response.getStatus()).isEqualTo(200);
                assertWebAccessToken(group(REFRESH_BODY, response.getContentAsString()));
                assertSessionCookie(response);
            }
        }

        @Test
        @DisplayName("answers 400 when there is no cookie, whatever the body holds")
        void missingCookie() throws Exception {
            String cookie = assertSessionCookie(perform(login()));

            for (MockHttpServletRequestBuilder request : List.of(
                    post("/api/v1/auth/refresh"),
                    post("/api/v1/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"refreshToken\":\"" + cookie + "\"}"))) {
                MockHttpServletResponse response = perform(request);

                assertThat(response.getStatus()).isEqualTo(400);
                assertThat(response.getHeaderNames()).containsExactly("Content-Type");
                assertStatusAndMessage(response, 400, "Refresh Token Cookie missing");
            }
        }

        @Test
        @DisplayName("clears the cookie for an unknown token")
        void unknown() throws Exception {
            assertClearedCookie(perform(refresh(UUID.randomUUID().toString())),
                    "Refresh token not found, please login again.");
        }

        @Test
        @DisplayName("revokes the session when a rotated token comes back, without a grace time")
        void replay() throws Exception {
            String first = assertSessionCookie(perform(login()));
            String second = assertSessionCookie(perform(refresh(first)));

            assertClearedCookie(perform(refresh(first)), "Unusual activity detected, please login again.");
            assertClearedCookie(perform(refresh(second)), "Unusual activity detected, please login again.");
            assertThat(refreshTokens.findAll()).hasSize(2).allMatch(RefreshToken::isRevoked);
        }

        @Test
        @DisplayName("revokes the session when the client address changes")
        void otherAddress() throws Exception {
            String cookie = assertSessionCookie(perform(login().header("X-Forwarded-For", "203.0.113.7, 10.0.0.1")));

            assertClearedCookie(perform(refresh(cookie).header("X-Forwarded-For", "198.51.100.9")),
                    "Unusual activity detected, please login again.");
            assertThat(refreshTokens.findAll()).hasSize(1).allMatch(RefreshToken::isRevoked);
        }

        @Test
        @DisplayName("clears the cookie of an expired session and removes it")
        void expired() throws Exception {
            String cookie = assertSessionCookie(perform(login()));
            RefreshToken stored = refreshTokens.findAll().get(0);
            stored.setExpiryDate(Instant.now().minus(Duration.ofMinutes(1)));
            refreshTokens.save(stored);

            assertClearedCookie(perform(refresh(cookie)), "Invalid or Expired Refresh Token");
            assertThat(refreshTokens.findAll()).isEmpty();
        }
    }

    @Nested
    @DisplayName("POST /logout")
    class Logout {

        @Test
        @DisplayName("clears the cookie and removes the session")
        void success() throws Exception {
            String cookie = assertSessionCookie(perform(login()));

            assertLoggedOut(perform(post("/api/v1/auth/logout").cookie(new Cookie("refresh_token", cookie))));
            assertThat(refreshTokens.findAll()).isEmpty();
        }

        @Test
        @DisplayName("answers the same without a cookie or with an unknown one")
        void withoutSession() throws Exception {
            assertLoggedOut(perform(post("/api/v1/auth/logout")));
            assertLoggedOut(perform(post("/api/v1/auth/logout")
                    .cookie(new Cookie("refresh_token", UUID.randomUUID().toString()))));
        }

        @Test
        @DisplayName("never looks at the request body")
        void ignoresBody() throws Exception {
            String cookie = assertSessionCookie(perform(login()));

            assertLoggedOut(perform(post("/api/v1/auth/logout").contentType(MediaType.APPLICATION_JSON)
                    .content("{\"refreshToken\":\"" + cookie + "\"}")));
            assertLoggedOut(perform(post("/api/v1/auth/logout").contentType(MediaType.TEXT_PLAIN).content("{")));
            assertThat(refreshTokens.findAll()).hasSize(1);
        }

        private void assertLoggedOut(MockHttpServletResponse response) throws Exception {
            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getHeaderNames()).containsExactlyInAnyOrder("Set-Cookie", "Content-Type");
            assertThat(response.getHeaders("Set-Cookie")).containsExactly(CLEARED_COOKIE);
            assertThat(response.getContentAsString()).isEqualTo("{\"message\":\"Logout successful\"}");
        }
    }

    private MockHttpServletResponse perform(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse();
    }

    private static MockHttpServletRequestBuilder login() {
        return post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"john.doe\",\"password\":\"Str0ng@Pass\"}");
    }

    private MockHttpServletRequestBuilder verifyMfa(String code) {
        return post("/api/v1/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"identifier\":\"" + user.getEmail() + "\",\"otp\":\"" + code + "\"}");
    }

    private static MockHttpServletRequestBuilder refresh(String cookie) {
        return post("/api/v1/auth/refresh").cookie(new Cookie("refresh_token", cookie));
    }

    private void enableMfa() {
        user.setMfaEnabled(true);
        users.save(user);
        when(otpStore.generateCode()).thenReturn("123456");
        when(restTemplate.postForEntity(anyString(), any(), eq(String.class))).thenReturn(ResponseEntity.ok(""));
    }

    private static String group(Pattern pattern, String text) {
        Matcher matcher = pattern.matcher(text);
        assertThat(matcher.matches()).as("%s matches %s", text, pattern).isTrue();
        return matcher.group(1);
    }

    /** Returns the cookie value. */
    private static String assertSessionCookie(MockHttpServletResponse response) {
        List<String> cookies = response.getHeaders("Set-Cookie");
        assertThat(cookies).hasSize(1);
        Matcher matcher = SESSION_COOKIE.matcher(cookies.get(0));
        assertThat(matcher.matches()).as(cookies.get(0)).isTrue();
        assertThat(Long.parseLong(matcher.group(2))).isBetween(604_790L, 604_800L);
        return matcher.group(1);
    }

    private static void assertClearedCookie(MockHttpServletResponse response, String message) throws Exception {
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderNames()).containsExactlyInAnyOrder("Set-Cookie", "Content-Type");
        assertThat(response.getHeaders("Set-Cookie")).containsExactly(CLEARED_COOKIE);
        assertStatusAndMessage(response, 200, message);
    }

    /** These bodies come from Map.of, whose key order differs from one JVM to the next. */
    private static void assertStatusAndMessage(MockHttpServletResponse response, int statusCode, String message)
            throws Exception {
        assertThat(response.getContentAsString()).isIn(
                "{\"statusCode\":" + statusCode + ",\"message\":\"" + message + "\"}",
                "{\"message\":\"" + message + "\",\"statusCode\":" + statusCode + "}");
    }

    private void assertWebAccessToken(String jwt) throws Exception {
        String[] parts = jwt.split("\\.");
        assertThat(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8))
                .isEqualTo("{\"alg\":\"HS384\"}");
        JsonNode claims = new ObjectMapper().readTree(Base64.getUrlDecoder().decode(parts[1]));
        List<String> names = new ArrayList<>();
        claims.fieldNames().forEachRemaining(names::add);
        assertThat(names).containsExactly("sub", "tenantType", "role", "accessLevel", "userFullName", "tenantId",
                "userId", "superAdmin", "username", "iat", "exp");
        assertThat(claims.get("sub").asText()).isEqualTo("john.doe");
        assertThat(claims.get("userId").asText()).isEqualTo(user.getUserId().toString());
        assertThat(claims.get("tenantId").asText()).isEqualTo(user.getTenantId().toString());
        assertThat(claims.get("role").toString()).isEqualTo("[\"ROLE_USER\"]");
        assertThat(claims.get("exp").asLong() - claims.get("iat").asLong()).isEqualTo(30 * 60);
    }
}
