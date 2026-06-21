package com.authservice.domain.repository;

import com.authservice.domain.entity.UserClientRole;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface UserClientRoleRepository extends JpaRepository<UserClientRole, UUID> {

    List<UserClientRole> findByUserIdAndClientId(UUID userId, String clientId);

    boolean existsByUserIdAndClientId(UUID userId, String clientId);

    @Query("SELECT ucr.role FROM UserClientRole ucr WHERE ucr.userId = :userId AND ucr.clientId = :clientId")
    List<String> findRolesByUserIdAndClientId(@Param("userId") UUID userId, @Param("clientId") String clientId);

    void deleteByUserIdAndClientId(UUID userId, String clientId);
}
