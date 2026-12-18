package com.iotmining.services.auth.exceptions;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.mock.http.MockHttpInputMessage;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("GlobalExceptionHandler")
class GlobalExceptionHandlerTest {

    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();
    private final MockHttpServletRequest browser = new MockHttpServletRequest("POST", "/api/v1/auth/login");

    @Test
    @DisplayName("maps bean-validation failures to a 400 with field → message entries")
    void mapsValidationErrors() throws NoSuchMethodException {
        ResponseEntity<Map<String, Object>> response = handler.handleValidationExceptions(invalidLogin(), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody())
                .containsEntry("statusCode", 400)
                .containsEntry("error", "Validation Failed")
                .containsEntry("username", "Username is mandatory")
                .containsEntry("password", "Password is mandatory");
        assertThat(response.getHeaders()).isEmpty();
    }

    @Test
    @DisplayName("maps UserMessageException to a 400 with the user-facing message")
    void mapsUserMessageException() {
        ResponseEntity<Map<String, Object>> response =
                handler.handleUserMessageException(new UserMessageException("Account is disabled"), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody())
                .containsEntry("statusCode", 400)
                .containsEntry("message", "Account is disabled");
    }

    @Test
    @DisplayName("maps RateLimitExceededException to a 429")
    void mapsRateLimitException() {
        ResponseEntity<?> response =
                handler.handleRateLimitExceededException(new RateLimitExceededException("Too many requests"), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        assertThat(response.getBody()).isEqualTo("Too many requests");
        assertThat(response.getHeaders()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(longs = {44_001, 45_000})
    @DisplayName("adds Retry-After in whole seconds, rounded up, when the wait is known")
    void rateLimitRetryAfter(long waitMillis) {
        ResponseEntity<?> response = handler.handleRateLimitExceededException(
                new RateLimitExceededException("Too many requests", Duration.ofMillis(waitMillis)), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        assertThat(response.getBody()).isEqualTo("Too many requests");
        assertThat(response.getHeaders().toSingleValueMap()).containsExactly(Map.entry("Retry-After", "45"));
    }

    @Test
    @DisplayName("Retry-After is at least one second")
    void rateLimitRetryAfterMinimum() {
        ResponseEntity<?> response = handler.handleRateLimitExceededException(
                new RateLimitExceededException("Too many requests", Duration.ZERO), browser);

        assertThat(response.getHeaders().getFirst("Retry-After")).isEqualTo("1");
    }

    @Test
    @DisplayName("maps AccessDeniedException to a 403")
    void mapsAccessDeniedException() {
        ResponseEntity<Map<String, Object>> response = handler.handleAccessDeniedException(
                new AccessDeniedException("Not authorized to view users for this tenant."), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(response.getBody())
                .containsEntry("statusCode", 403)
                .containsEntry("error", "Forbidden")
                .containsEntry("message", "Not authorized to view users for this tenant.");
    }

    @Test
    @DisplayName("maps unexpected exceptions to a 500 without leaking internals")
    void mapsUnexpectedException() {
        ResponseEntity<Map<String, Object>> response =
                handler.handleUnexpectedException(new IllegalStateException("db connection pool exhausted"), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody())
                .containsEntry("statusCode", 500)
                .containsEntry("error", "Internal Server Error")
                .extractingByKey("message")
                .asString()
                .doesNotContain("db connection pool exhausted");
    }

    @Test
    @DisplayName("an unreadable body stays a 500 for browsers")
    void browserUnreadableBody() {
        ResponseEntity<Map<String, Object>> response = handler.handleUnexpectedException(unreadable(), browser);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getHeaders()).isEmpty();
    }

    @Nested
    @DisplayName("in mobile mode")
    class Mobile {

        @ParameterizedTest
        @ValueSource(strings = {"/api/v1/auth/login", "/api/v1/auth/mfa/verify", "/api/v1/auth/refresh",
                "/api/v1/auth/logout"})
        @DisplayName("answers {statusCode, message} with no-store on the four endpoints")
        void endpoints(String path) {
            assertMobile(handler.handleUnexpectedException(new IllegalStateException("db down"), mobile(path)),
                    HttpStatus.INTERNAL_SERVER_ERROR, "Something went wrong. Please try again later.");
        }

        @ParameterizedTest
        @ValueSource(strings = {"/api/v1/auth/register", "/api/v1/auth/password-reset/init", "/api/v1/auth/me",
                "/api/v1/auth/login/extra", "/api/v1/auth/super-admin/login"})
        @DisplayName("keeps the browser shape on every other endpoint")
        void otherEndpoints(String path) {
            ResponseEntity<Map<String, Object>> response =
                    handler.handleUnexpectedException(new IllegalStateException("db down"), mobile(path));

            assertThat(response.getBody()).containsEntry("error", "Internal Server Error");
            assertThat(response.getHeaders()).isEmpty();
        }

        @Test
        @DisplayName("recognises the endpoints behind a context path")
        void contextPath() {
            MockHttpServletRequest request = mobile("/auth/api/v1/auth/login");
            request.setContextPath("/auth");

            assertMobile(handler.handleUnexpectedException(new IllegalStateException("db down"), request),
                    HttpStatus.INTERNAL_SERVER_ERROR, "Something went wrong. Please try again later.");
        }

        @Test
        @DisplayName("needs X-Client: mobile")
        void needsClientHeader() {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/auth/login");
            request.addHeader("X-Client", "web");

            assertThat(handler.handleUnexpectedException(new IllegalStateException("db down"), request).getBody())
                    .containsEntry("error", "Internal Server Error");
        }

        @Test
        @DisplayName("validation: 400 naming every field, sorted")
        void validation() throws NoSuchMethodException {
            assertMobile(handler.handleValidationExceptions(invalidLogin(), mobile("/api/v1/auth/login")),
                    HttpStatus.BAD_REQUEST, "password: Password is mandatory; username: Username is mandatory");
        }

        @Test
        @DisplayName("rate limit: 429 with Retry-After")
        void rateLimit() {
            ResponseEntity<?> response = handler.handleRateLimitExceededException(
                    new RateLimitExceededException("Rate limit exceeded", Duration.ofMillis(44_001)),
                    mobile("/api/v1/auth/login"));

            assertMobile(response, HttpStatus.TOO_MANY_REQUESTS, "Too many requests. Please try again later.");
            assertThat(response.getHeaders().getFirst("Retry-After")).isEqualTo("45");
        }

        @Test
        @DisplayName("rate limit without a known wait: 429 without Retry-After")
        void rateLimitUnknownWait() {
            ResponseEntity<?> response = handler.handleRateLimitExceededException(
                    new RateLimitExceededException("Rate limit exceeded"), mobile("/api/v1/auth/mfa/verify"));

            assertMobile(response, HttpStatus.TOO_MANY_REQUESTS, "Too many requests. Please try again later.");
            assertThat(response.getHeaders().getFirst("Retry-After")).isNull();
        }

        @Test
        @DisplayName("user message: 400 with that message")
        void userMessage() {
            assertMobile(handler.handleUserMessageException(new UserMessageException("Account is disabled"),
                    mobile("/api/v1/auth/login")), HttpStatus.BAD_REQUEST, "Account is disabled");
        }

        @Test
        @DisplayName("access denied: 403 without the exception text")
        void accessDenied() {
            assertMobile(handler.handleAccessDeniedException(new AccessDeniedException("internal detail"),
                    mobile("/api/v1/auth/login")), HttpStatus.FORBIDDEN, "Forbidden");
        }

        @Test
        @DisplayName("unreadable body: 400")
        void unreadableBody() {
            assertMobile(handler.handleUnexpectedException(unreadable(), mobile("/api/v1/auth/login")),
                    HttpStatus.BAD_REQUEST, "Request body is missing or not valid JSON.");
        }

        @Test
        @DisplayName("a request the framework rejects keeps its 4xx status")
        void frameworkRejection() {
            assertMobile(handler.handleUnexpectedException(new HttpRequestMethodNotSupportedException("GET"),
                    mobile("/api/v1/auth/login")), HttpStatus.METHOD_NOT_ALLOWED, "Method Not Allowed");
        }

        @Test
        @DisplayName("a 5xx status from the framework is a plain 500")
        void frameworkServerError() {
            assertMobile(handler.handleUnexpectedException(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE),
                            mobile("/api/v1/auth/refresh")),
                    HttpStatus.INTERNAL_SERVER_ERROR, "Something went wrong. Please try again later.");
        }

        private MockHttpServletRequest mobile(String path) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
            request.addHeader("X-Client", "mobile");
            return request;
        }

        private void assertMobile(ResponseEntity<?> response, HttpStatus status, String message) {
            assertThat(response.getStatusCode()).isEqualTo(status);
            assertThat(response.getHeaders().getCacheControl()).isEqualTo("no-store");
            assertThat(response.getBody()).isEqualTo(Map.of("statusCode", status.value(), "message", message));
        }
    }

    private MethodArgumentNotValidException invalidLogin() throws NoSuchMethodException {
        BeanPropertyBindingResult bindingResult = new BeanPropertyBindingResult(new Object(), "loginRequest");
        bindingResult.addError(new FieldError("loginRequest", "username", "Username is mandatory"));
        bindingResult.addError(new FieldError("loginRequest", "password", "Password is mandatory"));
        MethodParameter parameter = new MethodParameter(
                getClass().getDeclaredMethod("sampleMethod", String.class), 0);
        return new MethodArgumentNotValidException(parameter, bindingResult);
    }

    private static HttpMessageNotReadableException unreadable() {
        return new HttpMessageNotReadableException("JSON parse error", new MockHttpInputMessage(new byte[0]));
    }

    @SuppressWarnings("unused")
    private void sampleMethod(String argument) {
        // referenced reflectively to build a MethodParameter for the validation test
    }
}
