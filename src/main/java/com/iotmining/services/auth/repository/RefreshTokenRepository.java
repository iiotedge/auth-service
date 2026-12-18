package com.iotmining.services.auth.repository;

import com.iotmining.services.auth.entity.RefreshToken;
import com.iotmining.services.auth.entity.User;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    // Browser and mobile sessions share this table but never see each other's
    // rows: methods with "Mobile" in their name touch only mobile rows,
    // findByToken and deleteByUser only browser rows.

    @Query("SELECT r FROM refreshtoken r WHERE r.token = :token AND r.clientType IS NULL")
    Optional<RefreshToken> findByToken(@Param("token") String token);

    /** Ends the user's browser sessions; {@link #deleteMobileByUser} is the counterpart for mobile ones. */
    @Modifying
    @Query("DELETE FROM refreshtoken r WHERE r.user = :user AND r.clientType IS NULL")
    void deleteByUser(@Param("user") User user);

    @Query("SELECT r FROM refreshtoken r WHERE r.token = :tokenHash AND r.clientType = 'mobile'")
    Optional<RefreshToken> findMobileByTokenHash(@Param("tokenHash") String tokenHash);

    @Query("SELECT r.user.userId FROM refreshtoken r WHERE r.token = :tokenHash AND r.clientType = 'mobile'")
    Optional<UUID> findMobileUserIdByTokenHash(@Param("tokenHash") String tokenHash);

    @Query("SELECT r.familyId FROM refreshtoken r WHERE r.token = :tokenHash AND r.clientType = 'mobile'")
    Optional<UUID> findMobileFamilyIdByTokenHash(@Param("tokenHash") String tokenHash);

    // User and device are redundant but let the query use the (user_id, client_type, device_id) index.
    @Query("SELECT r FROM refreshtoken r WHERE r.user = :user AND r.clientType = 'mobile' "
            + "AND r.deviceId = :deviceId AND r.parentId = :parentId")
    List<RefreshToken> findMobileByParentId(@Param("user") User user, @Param("deviceId") String deviceId,
                                            @Param("parentId") Long parentId);

    /** The device that has gone longest without a login or refresh comes first. */
    @Query("SELECT r.deviceId FROM refreshtoken r WHERE r.user = :user AND r.clientType = 'mobile' "
            + "GROUP BY r.deviceId ORDER BY MAX(r.expiryDate), MAX(r.id)")
    List<String> findMobileDeviceIdsByLastUse(@Param("user") User user);

    /** Whether the device has a mobile session of the user. */
    @Query("SELECT COUNT(r) > 0 FROM refreshtoken r WHERE r.user.userId = :userId AND r.clientType = 'mobile' "
            + "AND r.deviceId = :deviceId")
    boolean existsMobileByUserIdAndDeviceId(@Param("userId") UUID userId, @Param("deviceId") String deviceId);

    @Modifying
    @Query("DELETE FROM refreshtoken r WHERE r.user = :user AND r.clientType = 'mobile'")
    void deleteMobileByUser(@Param("user") User user);

    @Modifying
    @Query("DELETE FROM refreshtoken r WHERE r.user = :user AND r.clientType = 'mobile' AND r.deviceId = :deviceId")
    void deleteMobileByUserAndDeviceId(@Param("user") User user, @Param("deviceId") String deviceId);

    // The user is redundant but lets the delete use the (user_id, client_type, device_id) index.
    @Modifying
    @Query("DELETE FROM refreshtoken r WHERE r.user = :user AND r.clientType = 'mobile' AND r.familyId = :familyId")
    void deleteMobileFamily(@Param("user") User user, @Param("familyId") UUID familyId);

    /** Reuse-detection response: revokes every still-open token in a family, not just the one presented. */
    @Modifying
    @Query("UPDATE refreshtoken r SET r.revoked = true, r.revokedAt = :now WHERE r.familyId = :familyId AND r.revoked = false")
    void revokeFamily(@Param("familyId") UUID familyId, @Param("now") Instant now);

    // RefreshToken's @Entity(name = "refreshtoken") sets an explicit JPQL
    // entity name, distinct from the Java class name - must match here too.
    @Query("SELECT r.id FROM refreshtoken r WHERE r.expiryDate < :cutoff")
    List<Long> findIdsExpiredBefore(@Param("cutoff") Instant cutoff, Pageable pageable);

    /** One bounded batch of a TokenCleanupService sweep - see its own doc comment for why this is batched. */
    default int deleteBatchByExpiryDateBefore(Instant cutoff, Pageable pageable) {
        List<Long> ids = findIdsExpiredBefore(cutoff, pageable);
        if (!ids.isEmpty()) {
            deleteAllByIdInBatch(ids);
        }
        return ids.size();
    }
}
