package com.authservice.domain.repository;

import com.authservice.domain.entity.PresignedRegistrationUrl;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PresignedRegistrationUrlRepository extends JpaRepository<PresignedRegistrationUrl, UUID> {
    Optional<PresignedRegistrationUrl> findByTokenAndActiveTrue(String token);
    List<PresignedRegistrationUrl> findAllByClientId(String clientId);
}
