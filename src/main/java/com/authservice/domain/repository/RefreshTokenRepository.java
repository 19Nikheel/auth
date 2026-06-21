package com.authservice.domain.repository;

import com.authservice.domain.entity.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    // Find all active tokens for a set of registered client IDs (for dashboard)
    List<RefreshToken> findAllByClientIdInAndRevokedFalse(Collection<String> clientIds);


    // Find existing row for this device
    Optional<RefreshToken> findByUserIdAndDeviceId(UUID userId, String deviceId);

    // Find full token details by current active JTI
    Optional<RefreshToken> findByCurrentJti(String currentJti);

    // Find token details by a past JTI (used for replay detection)
    @Query("""
        SELECT r
        FROM RefreshToken r
        WHERE r.v1 = :jti OR r.v2 = :jti OR r.v3 = :jti
    """)
    Optional<RefreshToken> findByPastJti(@Param("jti") String jti);

    // Step 1: validate + get version (find by currentJti)
    @Query("""
        SELECT r.version
        FROM RefreshToken r
        JOIN r.user u
        WHERE r.currentJti = :jti
        AND r.revoked = false
        AND u.enabled = true
    """)
    Optional<Long> findVersionByJti(@Param("jti") String jti);

    // Get the DB id by currentJti (needed for replay check)
    @Query("""
        SELECT r.id
        FROM RefreshToken r
        WHERE r.currentJti = :jti
    """)
    Optional<UUID> findIdByJti(@Param("jti") String jti);

    // Step 2: rotate — shift v1→v2→v3, set new currentJti
    @Modifying
    @Query("""
        UPDATE RefreshToken r
        SET r.v3         = r.v2,
            r.v2         = r.v1,
            r.v1         = r.currentJti,
            r.currentJti = :newJti,
            r.version    = r.version + 1
        WHERE r.currentJti = :oldJti
        AND r.version      = :version
    """)
    int rotateToken(
            @Param("oldJti")  String oldJti,
            @Param("newJti")  String newJti,
            @Param("version") long version
    );

    // Step 3: check if jti is in previous jtis (replay detection)
    @Query("""
        SELECT COUNT(r) > 0
        FROM RefreshToken r
        WHERE r.id = :id
        AND (r.v1 = :jti OR r.v2 = :jti OR r.v3 = :jti)
    """)
    boolean isPrevJti(
            @Param("id")  UUID id,
            @Param("jti") String jti
    );

    // Revoke on replay
    @Modifying
    @Query("""
        UPDATE RefreshToken r
        SET r.revoked = true
        WHERE r.id = :id
    """)
    void revokeById(@Param("id") UUID id);
}
