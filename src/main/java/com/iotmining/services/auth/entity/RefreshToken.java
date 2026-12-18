package com.iotmining.services.auth.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

/**
 * Rotation with reuse detection: every token issued from one login shares a
 * {@code familyId}. Rotating a token marks the old row {@code revoked}
 * (never hard-deleted while still unexpired) and inserts a new row with the
 * same familyId. A refresh request presenting an already-revoked token means
 * someone replayed a token this service already rotated away from - a sign
 * the token was stolen - and AuthenticationController responds by revoking
 * every row in that familyId, not just the one presented.
 *
 * {@code user} is @ManyToOne (not @OneToOne) precisely because a revoked
 * row and its successor legitimately coexist for a user until the revoked
 * one expires and TokenCleanupService sweeps it.
 *
 * <p>The above describes browser sessions ({@code clientType} null). Rows
 * with {@code clientType} {@value #CLIENT_MOBILE} belong to
 * MobileSessionService: {@code token} holds a hash, {@code deviceId} takes
 * the place of the IP address, and ending the session deletes its rows, so
 * {@code revoked} stays false. {@code rotatedAt} is set once the token was
 * used, {@code parentId} names the row whose use issued it, and
 * {@code supersededAt} is set once another token issued for the same parent
 * took its place.</p>
 */
@Entity(name = "refreshtoken")
@Table(indexes = @Index(name = "idx_refreshtoken_user_client_device", columnList = "user_id, client_type, device_id"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RefreshToken {

    public static final String CLIENT_MOBILE = "mobile";

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private long id;

    @ManyToOne
    @JoinColumn(name = "user_id", referencedColumnName = "user_id")
    private User user;

    @Column(nullable = false, unique = true)
    private String token;

    @Column(name = "ip_address")
    private String ipAddress;

    @Column(nullable = false)
    private Instant expiryDate;

    @Column(name = "family_id", nullable = false)
    private UUID familyId;

    @Column(name = "revoked", nullable = false)
    @Builder.Default
    private boolean revoked = false;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    // Nullable on purpose: ddl-auto adds these columns to a table that
    // already holds browser sessions.
    @Column(name = "client_type", length = 16)
    private String clientType;

    @Column(name = "device_id", length = 64)
    private String deviceId;

    @Column(name = "rotated_at")
    private Instant rotatedAt;

    @Column(name = "parent_id")
    private Long parentId;

    @Column(name = "superseded_at")
    private Instant supersededAt;
}
