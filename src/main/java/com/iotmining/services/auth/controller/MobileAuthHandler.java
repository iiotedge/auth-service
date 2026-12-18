package com.iotmining.services.auth.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iotmining.services.auth.dto.AuthResponseDTO;
import com.iotmining.services.auth.dto.MfaVerifyRequest;
import com.iotmining.services.auth.dto.MobileSessionRequest;
import com.iotmining.services.auth.dto.UserCredentialDTO;
import com.iotmining.services.auth.services.LoginResult;
import com.iotmining.services.auth.services.MobileRefreshLimiter;
import com.iotmining.services.auth.services.MobileSessionService;
import com.iotmining.services.auth.services.MobileSessionService.IssuedToken;
import com.iotmining.services.auth.services.MobileSessionService.RefreshOutcome;
import com.iotmining.services.auth.services.UserService;
import com.iotmining.services.auth.util.JwtTokenProvider;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UrlPathHelper;

import java.io.IOException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The mobile mode of AuthenticationController: requests with the header
 * {@code X-Client: mobile}. The refresh token travels in the body in both
 * directions, and the session belongs to the device named by
 * {@code X-Device-Id}. The refresh cookie is neither read nor set.
 */
@Component
@RequiredArgsConstructor
public class MobileAuthHandler {

    private static final String CLIENT_HEADER = "X-Client";
    private static final String DEVICE_HEADER = "X-Device-Id";
    private static final String MOBILE = "mobile";
    private static final Pattern UUID_FORMAT =
            Pattern.compile("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
    private static final int MAX_BODY_BYTES = 8 * 1024;
    public static final String TOO_MANY_REQUESTS = "Too many requests. Please try again later.";
    /** The endpoints of AuthenticationController that have a mobile mode. */
    private static final Set<String> MOBILE_PATHS = Set.of(
            "/api/v1/auth/login", "/api/v1/auth/mfa/verify", "/api/v1/auth/refresh", "/api/v1/auth/logout");

    private final UserService userService;
    private final MobileSessionService sessions;
    private final MobileRefreshLimiter refreshLimiter;
    private final ObjectMapper objectMapper;

    static boolean isMobile(HttpServletRequest request) {
        return MOBILE.equalsIgnoreCase(request.getHeader(CLIENT_HEADER));
    }

    /**
     * Whether the request is answered in mobile mode, also when the answer
     * comes from outside this class (rate limit, validation, errors).
     */
    public static boolean isMobileAuthRequest(HttpServletRequest request) {
        return isMobile(request)
                && MOBILE_PATHS.contains(UrlPathHelper.defaultInstance.getPathWithinApplication(request));
    }

    public ResponseEntity<Map<String, Object>> login(UserCredentialDTO credentials, HttpServletRequest request) {
        Optional<String> deviceId = deviceId(request);
        return withSession(userService.login(credentials, sessionClaims(deviceId)), deviceId);
    }

    public ResponseEntity<Map<String, Object>> verifyMfa(MfaVerifyRequest verification, HttpServletRequest request) {
        Optional<String> deviceId = deviceId(request);
        return withSession(userService.completeMfaLogin(verification, sessionClaims(deviceId)), deviceId);
    }

    public ResponseEntity<Map<String, Object>> refresh(HttpServletRequest request) throws IOException {
        Optional<String> deviceId = deviceId(request);
        if (deviceId.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, "X-Device-Id header missing or not a UUID");
        }
        Optional<String> refreshToken = refreshToken(request);
        if (refreshToken.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, "Refresh token missing in the request body");
        }

        // Counted here, before the session is locked. Whether the session limit
        // applies is decided under the lock: only when a token would be issued.
        Optional<UUID> session = sessions.findSessionId(refreshToken.get());
        if (session.isEmpty()) {
            Optional<Duration> wait = refreshLimiter.acquireForUnknownToken(request.getRemoteAddr());
            if (wait.isPresent()) {
                return tooManyRequests(wait.get());
            }
        }
        Optional<Duration> overLimit = session.flatMap(refreshLimiter::acquireForSession);

        RefreshOutcome outcome = sessions.refresh(refreshToken.get(), deviceId.get(), overLimit);
        return switch (outcome) {
            case RefreshOutcome.Issued issued -> refreshed(issued.token(), deviceId);
            case RefreshOutcome.Limited limited -> tooManyRequests(limited.retryAfter());
            case RefreshOutcome.Rejected rejected -> loginAgain();
        };
    }

    private static ResponseEntity<Map<String, Object>> refreshed(IssuedToken issued, Optional<String> deviceId) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("accessToken", JwtTokenProvider.generateAccessToken(issued.user(), sessionClaims(deviceId)));
        body.put("refreshToken", issued.refreshToken());
        body.put("refreshExpiresAt", issued.expiresAt().toEpochMilli());
        return respond(HttpStatus.OK.value(), body);
    }

    public ResponseEntity<Map<String, Object>> logout(HttpServletRequest request) throws IOException {
        refreshToken(request).ifPresent(sessions::close);
        return respond(HttpStatus.OK.value(), Map.of("message", "Logout successful"));
    }

    /** Adds a refresh token to a completed login; failed logins and MFA challenges pass unchanged. */
    private ResponseEntity<Map<String, Object>> withSession(LoginResult login, Optional<String> deviceId) {
        Map<String, Object> response = login.response();
        if (deviceId.isPresent() && login.complete()) {
            Optional<IssuedToken> issued = sessions.open(login.userId(), deviceId.get(), login.passwordFingerprint());
            if (issued.isEmpty()) {
                return loginAgain();
            }
            AuthResponseDTO data = (AuthResponseDTO) response.get("data");
            data.setRefreshToken(issued.get().refreshToken());
            data.setRefreshExpiresAt(issued.get().expiresAt().toEpochMilli());
        }
        return respond((Integer) response.get("statusCode"), response);
    }

    private static Map<String, String> sessionClaims(Optional<String> deviceId) {
        return deviceId.map(id -> Map.of("client", MOBILE, "did", id)).orElse(Map.of());
    }

    private static Optional<String> deviceId(HttpServletRequest request) {
        return Optional.ofNullable(request.getHeader(DEVICE_HEADER))
                .filter(value -> UUID_FORMAT.matcher(value).matches())
                .map(value -> value.toLowerCase(Locale.ROOT));
    }

    private Optional<String> refreshToken(HttpServletRequest request) throws IOException {
        return readBody(request)
                .map(MobileSessionRequest::getRefreshToken)
                .filter(value -> !value.isBlank());
    }

    /**
     * Read here and not through {@code @RequestBody}: browsers call the same
     * endpoints without a body or with one that is not JSON, and that must
     * not become an error. A body that is missing, malformed or too large
     * counts as absent.
     */
    private Optional<MobileSessionRequest> readBody(HttpServletRequest request) throws IOException {
        byte[] body = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            return Optional.empty();
        }
        try {
            return Optional.ofNullable(objectMapper.readValue(body, MobileSessionRequest.class));
        } catch (IOException e) {
            // Not a read error: the bytes are in memory. Jackson reports some malformed encodings this way.
            return Optional.empty();
        }
    }

    private static ResponseEntity<Map<String, Object>> loginAgain() {
        return error(HttpStatus.UNAUTHORIZED, "Please login again.");
    }

    /** A mobile-mode 429 with {@code Retry-After} in whole seconds, rounded up. */
    public static ResponseEntity<Map<String, Object>> tooManyRequests(Duration wait) {
        long seconds = Math.max(1, wait.plusMillis(999).toSeconds());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(seconds))
                .body(errorBody(HttpStatus.TOO_MANY_REQUESTS, TOO_MANY_REQUESTS));
    }

    /** A mobile-mode error: {@code {statusCode, message}} with {@code Cache-Control: no-store}. */
    public static ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
        return respond(status.value(), errorBody(status, message));
    }

    private static Map<String, Object> errorBody(HttpStatus status, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("statusCode", status.value());
        body.put("message", message);
        return body;
    }

    private static ResponseEntity<Map<String, Object>> respond(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
