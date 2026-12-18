package com.iotmining.services.auth.services;

import com.iotmining.services.auth.configuration.MobileSessionProperties;
import com.iotmining.services.auth.entity.RefreshToken;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.repository.UserRepository;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Refresh sessions of the mobile app: one per device, next to the browser
 * session that RefreshTokenService manages in the same table.
 *
 * <p>Every refresh replaces the token. If the answer is lost on the way, the
 * app repeats the request with the same token and gets another successor, as
 * long as no earlier successor was used. The first successor that is used
 * wins; using one of the others, or the old token again, ends the session.</p>
 *
 * <p>Every change first locks the row of the user, as RefreshTokenService
 * does. Requests of one user are therefore handled one after the other, and
 * a session that is being ended cannot gain a token at the same moment.</p>
 *
 * <p>Whenever a session ends, a {@link MobileSessionsEnded} event names the
 * device, or all devices of the user.</p>
 */
@Slf4j
@Service
public class MobileSessionService {

    private enum RefreshResult {
        OK, GRACE, RECOVERED, LIMITED, SUPERSEDED, REPLAY, DEVICE_MISMATCH, EXPIRED, UNKNOWN, DISABLED
    }

    private static final int TOKEN_BYTES = 32;
    private static final Duration RECOVERY_TIME = Duration.ofHours(24);
    private static final int MAX_SUCCESSORS = 50;
    private static final String ROLE_SUPER_ADMIN = "ROLE_SUPER_ADMIN";

    private final RefreshTokenRepository refreshTokens;
    private final UserRepository users;
    private final MobileSessionProperties properties;
    private final Clock clock;
    private final ApplicationEventPublisher events;
    private final SecureRandom random = new SecureRandom();
    private final Map<RefreshResult, Counter> refreshCounters = new EnumMap<>(RefreshResult.class);

    public MobileSessionService(RefreshTokenRepository refreshTokens, UserRepository users,
                                MobileSessionProperties properties, Clock clock, MeterRegistry meters,
                                ApplicationEventPublisher events) {
        this.refreshTokens = refreshTokens;
        this.users = users;
        this.properties = properties;
        this.clock = clock;
        this.events = events;
        for (RefreshResult result : RefreshResult.values()) {
            refreshCounters.put(result, Counter.builder("auth.mobile.refresh")
                    .description("Refresh requests of the mobile app by result")
                    .tag("result", result.name().toLowerCase(Locale.ROOT))
                    .register(meters));
        }
    }

    /** A refresh token as the app receives it. Only its hash is stored. */
    public record IssuedToken(User user, String refreshToken, Instant expiresAt) {
        @Override
        public String toString() {
            return "IssuedToken[userId=" + user.getUserId() + ", expiresAt=" + expiresAt + "]";
        }
    }

    /** What a refresh comes to. */
    public sealed interface RefreshOutcome {

        /** The next token of the session. */
        record Issued(IssuedToken token) implements RefreshOutcome {
        }

        /** Nothing has changed; the same token can be presented again after the wait. */
        record Limited(Duration retryAfter) implements RefreshOutcome {
        }

        /** The app has to log in again. */
        record Rejected() implements RefreshOutcome {
        }
    }

    /**
     * Starts a session for the device and ends the one it had, plus the least
     * recently used ones above the limit.
     *
     * @param checkedPassword {@link LoginResult#fingerprint} of the password
     *                        hash the login was checked against
     * @return nothing if the password was changed or the account disabled
     *         since that check
     */
    @Transactional
    public Optional<IssuedToken> open(UUID userId, String deviceId, String checkedPassword) {
        User user = users.findByIdForUpdate(userId)
                .orElseThrow(() -> new IllegalStateException("User not found with ID: " + userId));
        boolean unchanged = users.findPasswordOfActiveUser(userId)
                .map(LoginResult::fingerprint)
                .filter(current -> current.equals(checkedPassword))
                .isPresent();
        if (!unchanged) {
            return Optional.empty();
        }

        refreshTokens.deleteMobileByUserAndDeviceId(user, deviceId);
        List<String> otherDevices = refreshTokens.findMobileDeviceIdsByLastUse(user);
        int surplus = otherDevices.size() + 1 - properties.maxDevices();
        for (int i = 0; i < surplus; i++) {
            refreshTokens.deleteMobileByUserAndDeviceId(user, otherDevices.get(i));
            events.publishEvent(MobileSessionsEnded.onDevice(userId, otherDevices.get(i)));
        }

        return Optional.of(issue(user, deviceId, UUID.randomUUID(), null, clock.instant()));
    }

    /** The session a token belongs to, whether or not the token can still be used. */
    public Optional<UUID> findSessionId(String refreshToken) {
        return refreshTokens.findMobileFamilyIdByTokenHash(hash(refreshToken));
    }

    /**
     * Returns the next token of the session, or tells the app to log in again.
     *
     * @param overLimit how long to wait if the session has used up its
     *                  refreshes. It applies only when a token would be
     *                  issued; a token that ends the session ends it anyway.
     */
    @Transactional
    public RefreshOutcome refresh(String refreshToken, String deviceId, Optional<Duration> overLimit) {
        Optional<RefreshToken> found = findAndLock(refreshToken);
        if (found.isEmpty()) {
            return reject(RefreshResult.UNKNOWN);
        }

        RefreshToken token = found.get();
        User user = token.getUser();
        Instant now = clock.instant();

        if (token.getSupersededAt() != null) {
            return revoke(token, RefreshResult.SUPERSEDED);
        }
        if (!deviceId.equals(token.getDeviceId())) {
            return revoke(token, RefreshResult.DEVICE_MISMATCH);
        }
        if (!now.isBefore(token.getExpiryDate())) {
            return reject(RefreshResult.EXPIRED);
        }
        if (!Boolean.TRUE.equals(user.getIsAccountActive())) {
            deleteSession(token);
            events.publishEvent(MobileSessionsEnded.onAllDevices(user.getUserId()));
            return reject(RefreshResult.DISABLED);
        }

        if (token.getRotatedAt() == null) {
            return succeed(token, now, RefreshResult.OK, overLimit, () -> {
                token.setRotatedAt(now);
                if (token.getParentId() != null) {
                    supersedeUnused(issuedFor(token, token.getParentId()), now);
                }
            });
        }

        List<RefreshToken> successors = issuedFor(token, token.getId());
        boolean repeatable = successors.size() < MAX_SUCCESSORS
                && successors.stream().allMatch(successor -> successor.getRotatedAt() == null);
        // Counted from the first use; repeating the request does not extend it.
        Duration sinceUse = Duration.between(token.getRotatedAt(), now);

        if (repeatable && sinceUse.toMillis() < properties.refreshGraceMs()) {
            return succeed(token, now, RefreshResult.GRACE, overLimit, () -> { });
        }
        if (repeatable && sinceUse.compareTo(RECOVERY_TIME) < 0 && !isSuperAdmin(user)) {
            return succeed(token, now, RefreshResult.RECOVERED, overLimit, () -> supersedeUnused(successors, now));
        }
        return revoke(token, RefreshResult.REPLAY);
    }

    /** Ends the session the token belongs to, also if the token was already replaced. Unknown tokens are ignored. */
    @Transactional
    public void close(String refreshToken) {
        findAndLock(refreshToken).ifPresent(token -> {
            deleteSession(token);
            events.publishEvent(MobileSessionsEnded.onDevice(token.getUser().getUserId(), token.getDeviceId()));
        });
    }

    private Optional<RefreshToken> findAndLock(String refreshToken) {
        String tokenHash = hash(refreshToken);
        // The token is read only once the lock is held, so that it shows what
        // a request that held the lock before has changed.
        return refreshTokens.findMobileUserIdByTokenHash(tokenHash)
                .flatMap(users::findByIdForUpdate)
                .flatMap(user -> refreshTokens.findMobileByTokenHash(tokenHash));
    }

    private List<RefreshToken> issuedFor(RefreshToken token, Long parentId) {
        return refreshTokens.findMobileByParentId(token.getUser(), token.getDeviceId(), parentId);
    }

    private static void supersedeUnused(List<RefreshToken> tokens, Instant now) {
        tokens.stream()
                .filter(token -> token.getRotatedAt() == null && token.getSupersededAt() == null)
                .forEach(token -> token.setSupersededAt(now));
    }

    private static boolean isSuperAdmin(User user) {
        return user.getRoles().stream().anyMatch(role -> ROLE_SUPER_ADMIN.equals(role.getName()));
    }

    /**
     * Issues a successor of the token after making the changes, or, if the
     * session is over its limit, changes nothing.
     */
    private RefreshOutcome succeed(RefreshToken token, Instant now, RefreshResult result,
                                   Optional<Duration> overLimit, Runnable changes) {
        if (overLimit.isPresent()) {
            count(RefreshResult.LIMITED);
            return new RefreshOutcome.Limited(overLimit.get());
        }
        changes.run();
        count(result);
        return new RefreshOutcome.Issued(
                issue(token.getUser(), token.getDeviceId(), token.getFamilyId(), token.getId(), now));
    }

    private IssuedToken issue(User user, String deviceId, UUID familyId, Long parentId, Instant now) {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        String refreshToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant expiresAt = now.plusMillis(properties.refreshTtlMs());

        refreshTokens.save(RefreshToken.builder()
                .user(user)
                .token(hash(refreshToken))
                .clientType(RefreshToken.CLIENT_MOBILE)
                .deviceId(deviceId)
                .familyId(familyId)
                .parentId(parentId)
                .expiryDate(expiresAt)
                .build());
        return new IssuedToken(user, refreshToken, expiresAt);
    }

    private RefreshOutcome revoke(RefreshToken token, RefreshResult reason) {
        log.warn("Mobile session revoked ({}) for user {} (family {})",
                reason, token.getUser().getUserId(), token.getFamilyId());
        deleteSession(token);
        events.publishEvent(MobileSessionsEnded.onDevice(token.getUser().getUserId(), token.getDeviceId()));
        return reject(reason);
    }

    private RefreshOutcome reject(RefreshResult reason) {
        count(reason);
        return new RefreshOutcome.Rejected();
    }

    // Deleted, not marked as in RefreshTokenService: a token without a row is unknown and cannot be repeated.
    private void deleteSession(RefreshToken token) {
        refreshTokens.deleteMobileFamily(token.getUser(), token.getFamilyId());
    }

    private void count(RefreshResult result) {
        refreshCounters.get(result).increment();
    }

    private static String hash(String refreshToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(refreshToken.getBytes(StandardCharsets.UTF_8));
            return "sha256:" + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
