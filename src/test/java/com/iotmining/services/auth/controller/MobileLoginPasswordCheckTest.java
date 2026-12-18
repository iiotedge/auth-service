package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.clients.NotificationClient;
import com.iotmining.services.auth.dto.PasswordResetConfirmDTO;
import com.iotmining.services.auth.entity.Role;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.exceptions.GlobalExceptionHandler;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.repository.RoleRepository;
import com.iotmining.services.auth.repository.UserRepository;
import com.iotmining.services.auth.services.CustomUserDetailsService;
import com.iotmining.services.auth.services.LoginResult;
import com.iotmining.services.auth.services.MobileRefreshLimiter;
import com.iotmining.services.auth.services.MobileSessionService;
import com.iotmining.services.auth.services.OtpStore;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.services.UserLoginDataService;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.support.PersistenceTestConfig;
import com.iotmining.services.auth.support.TestDataFactory;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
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
import org.springframework.orm.jpa.support.OpenEntityManagerInViewInterceptor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.authentication.configuration.EnableGlobalAuthentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.servlet.handler.WebRequestHandlerInterceptorAdapter;

import java.time.Duration;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Mobile login with the password check of the running service: the
 * authentication manager that Spring Security builds from the user details
 * service and the BCrypt encoder, as SecurityConfig does. Nothing on the
 * way from the password check to the new session is mocked.
 */
@SpringBootTest(
        classes = PersistenceTestConfig.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = "spring.config.name=auth-persistence-test")
@Import({AuthenticationController.class, MobileAuthHandler.class, UserService.class, RefreshTokenService.class,
        MobileSessionService.class, MobileSessionTest.Beans.class, MobileLoginPasswordCheckTest.Security.class})
@DisplayName("Mobile login with the real password check")
class MobileLoginPasswordCheckTest {

    private static final String PASSWORD = "Str0ng@Pass";
    private static final String NEW_PASSWORD = "N3w@Password";
    private static final String CODE = "123456";

    @TestConfiguration
    @EnableGlobalAuthentication
    static class Security {
        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder();
        }

        @Bean
        CheckedUsers userDetailsService(UserRepository users) {
            return new CheckedUsers(users);
        }

        @Bean
        AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
            return configuration.getAuthenticationManager();
        }
    }

    /** The service's user lookup, with a change that runs right after the user was read. */
    static class CheckedUsers extends CustomUserDetailsService {
        private volatile Runnable afterLookup = new NoChange();

        CheckedUsers(UserRepository users) {
            super(users);
        }

        /** A method, not a field: the bean is a proxy, and only calls reach the instance behind it. */
        void runAfterNextLookup(Runnable change) {
            afterLookup = change;
        }

        boolean changePending() {
            return !(afterLookup instanceof NoChange);
        }

        @Override
        public UserDetails loadUserByUsername(String usernameOrEmail) {
            UserDetails found = super.loadUserByUsername(usernameOrEmail);
            Runnable change = afterLookup;
            afterLookup = new NoChange();
            // Another request: it must not share the persistence context of this one.
            CompletableFuture.runAsync(change).orTimeout(20, TimeUnit.SECONDS).join();
            return found;
        }
    }

    private static final class NoChange implements Runnable {
        @Override
        public void run() {
        }
    }

    @MockitoBean private UserLoginDataService userLoginDataService;
    @MockitoBean private RestTemplate restTemplate;
    @MockitoBean private NotificationClient notificationClient;
    @MockitoBean private StringRedisTemplate redis;
    @MockitoBean private MobileRefreshLimiter refreshLimiter;

    @Autowired private AuthenticationController controller;
    @Autowired private AuthenticationManager authenticationManager;
    @Autowired private CheckedUsers checkedUsers;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private UserService userService;
    @Autowired private OtpStore otpStore;
    @Autowired private RefreshTokenRepository refreshTokens;
    @Autowired private UserRepository users;
    @Autowired private RoleRepository roles;
    @Autowired private EntityManagerFactory entityManagerFactory;

    private final ObjectMapper json = new ObjectMapper();
    private final String phone = UUID.randomUUID().toString();
    private MockMvc mockMvc;
    private User user;

    @BeforeEach
    void setUp() {
        TestDataFactory.initJwtProvider();
        OpenEntityManagerInViewInterceptor openInView = new OpenEntityManagerInViewInterceptor();
        openInView.setEntityManagerFactory(entityManagerFactory);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(new WebRequestHandlerInterceptorAdapter(openInView))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
        User newUser = TestDataFactory.user("john.doe");
        newUser.setUserId(null);
        newUser.setPassword(passwordEncoder.encode(PASSWORD));
        newUser.setRoles(new HashSet<>(Set.of(roles.save(new Role("ROLE_USER")))));
        user = users.save(newUser);
        when(restTemplate.postForEntity(anyString(), any(), eq(String.class))).thenReturn(ResponseEntity.ok(""));
    }

    @AfterEach
    void tearDown() {
        refreshTokens.deleteAll();
        users.deleteAll();
        roles.deleteAll();
    }

    @Test
    @DisplayName("the password check of the service is the one under test")
    void productionManager() {
        assertThat(authenticationManager.getClass().getSimpleName()).isEqualTo("ProviderManager");
        assertThat(user.getPassword()).startsWith("$2a$10$");
    }

    @Test
    @DisplayName("the right password opens a session that can be refreshed")
    void rightPassword() throws Exception {
        MockHttpServletResponse response = perform(mobile(login(PASSWORD)));

        assertThat(response.getStatus()).isEqualTo(200);
        String token = body(response).get("data").get("refreshToken").asText();
        assertThat(perform(refresh(token)).getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("a wrong password opens no session")
    void wrongPassword() throws Exception {
        MockHttpServletResponse response = perform(mobile(login("Wr0ng@Pass")));

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentAsString())
                .isEqualTo("{\"message\":\"Invalid username or password\",\"statusCode\":401}");
        assertThat(refreshTokens.count()).isZero();
        assertThat(users.findById(user.getUserId()).orElseThrow().getFailedLoginAttempts()).isEqualTo(1);
    }

    @Test
    @DisplayName("the second factor opens the session; the code record names the checked password only by a digest")
    void secondFactor() throws Exception {
        enableMfa();

        perform(mobile(login(PASSWORD)));
        Map<String, Object> record = otpStore.get(OtpStore.PURPOSE_LOGIN_MFA, user.getEmail());
        MockHttpServletResponse response = perform(mobile(verifyMfa()));

        assertThat(record).containsEntry("passwordFingerprint", LoginResult.fingerprint(user.getPassword()));
        assertThat(record.toString()).doesNotContain(user.getPassword());
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(body(response).get("data").has("refreshToken")).isTrue();
    }

    @Test
    @DisplayName("no session when the password is reset between the password and the second factor")
    void resetBeforeSecondFactor() throws Exception {
        enableMfa();
        perform(mobile(login(PASSWORD)));
        resetPassword();

        assertThat(perform(mobile(verifyMfa())).getStatus()).isEqualTo(401);
        assertThat(refreshTokens.count()).isZero();
    }

    @Test
    @DisplayName("no session when the password is reset while it is checked; the new password works")
    void resetDuringCheck() throws Exception {
        checkedUsers.runAfterNextLookup(this::resetPassword);

        assertThat(perform(mobile(login(PASSWORD))).getStatus()).isEqualTo(401);
        assertThat(checkedUsers.changePending()).isFalse();
        assertThat(refreshTokens.count()).isZero();

        assertThat(perform(mobile(login(PASSWORD))).getStatus()).isEqualTo(401);
        MockHttpServletResponse response = perform(mobile(login(NEW_PASSWORD)));
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(body(response).get("data").has("refreshToken")).isTrue();
    }

    @Test
    @DisplayName("no session when the account is disabled while the password is checked")
    void disabledDuringCheck() throws Exception {
        checkedUsers.runAfterNextLookup(() -> users.updateUserStatus(user.getUserId(), false));

        assertThat(perform(mobile(login(PASSWORD))).getStatus()).isEqualTo(401);
        assertThat(checkedUsers.changePending()).isFalse();
        assertThat(refreshTokens.count()).isZero();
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
        reset.setNewPassword(NEW_PASSWORD);
        assertThat(userService.confirmPasswordReset(reset)).containsEntry("statusCode", 200);
    }

    private MockHttpServletResponse perform(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse();
    }

    private MockHttpServletRequestBuilder mobile(MockHttpServletRequestBuilder request) {
        return request.header("X-Client", "mobile").header("X-Device-Id", phone);
    }

    private static MockHttpServletRequestBuilder login(String password) {
        return post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"john.doe\",\"password\":\"" + password + "\"}");
    }

    private MockHttpServletRequestBuilder verifyMfa() {
        return post("/api/v1/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"identifier\":\"" + user.getEmail() + "\",\"otp\":\"" + CODE + "\"}");
    }

    private MockHttpServletRequestBuilder refresh(String token) {
        return mobile(post("/api/v1/auth/refresh")).contentType(MediaType.APPLICATION_JSON)
                .content("{\"refreshToken\":\"" + token + "\"}");
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }
}
