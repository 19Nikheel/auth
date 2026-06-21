package com.authservice.service;

import com.authservice.dto.request.MauRegistrationRequest;
import com.authservice.dto.request.PresignedRegistrationRequest;
import com.authservice.dto.request.StandardRegistrationRequest;
import com.authservice.dto.response.PresignedRegistrationResponse;
import com.authservice.dto.response.PresignedUrlInfoResponse;
import com.authservice.dto.response.RegistrationResponse;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.entity.PresignedRegistrationUrl;
import com.authservice.domain.entity.User;
import com.authservice.domain.entity.UserClientRole;
import com.authservice.dto.mapper.UserMapper;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.domain.repository.PresignedRegistrationUrlRepository;
import com.authservice.domain.repository.UserClientRoleRepository;
import com.authservice.domain.repository.UserRepository;
import com.authservice.exception.ClientNotFoundException;
import com.authservice.exception.InvalidPresignedTokenException;
import com.authservice.exception.UsernameAlreadyExistsException;
import com.authservice.domain.enums.UserType;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
@Transactional
public class RegistrationService {

    private final UserRepository userRepository;
    private final OAuthClientRepository oAuthClientRepository;
    private final UserClientRoleRepository userClientRoleRepository;
    private final PresignedRegistrationUrlRepository presignedRegistrationUrlRepository;
    private final UserMapper userMapper;
    private final PasswordEncoder passwordEncoder;

    public RegistrationResponse registerMau(MauRegistrationRequest request) {
        log.info("Registering MAU user: {}", request.username());

        if (userRepository.existsByUsername(request.username())) {
            throw new UsernameAlreadyExistsException(request.username());
        }

        User user = userMapper.fromMauRegistration(request);
        user.setPassword(passwordEncoder.encode(request.password()));
        user = userRepository.save(user);

        log.info("MAU user registered successfully: {}", user.getUsername());
        return userMapper.toRegistrationResponse(user, "Registration successful");
    }

    public RegistrationResponse registerStandard(StandardRegistrationRequest request) {
        log.info("Registering standard user: {}", request.username());

        if (userRepository.existsByUsername(request.username())) {
            throw new UsernameAlreadyExistsException(request.username());
        }

        User user = userMapper.fromStandardRegistration(request);
        user.setPassword(passwordEncoder.encode(request.password()));
        user = userRepository.save(user);

        log.info("Standard user registered successfully: {}", user.getUsername());
        return userMapper.toRegistrationResponse(user, "Registration successful");
    }

    @Transactional(readOnly = true)
    public PresignedUrlInfoResponse getPresignedUrlInfo(String token, String username) {
        log.debug("Looking up presigned URL info for token: {}", token);

        PresignedRegistrationUrl presignedUrl = presignedRegistrationUrlRepository
                .findByTokenAndActiveTrue(token)
                .orElseThrow(() -> new InvalidPresignedTokenException(token));

        OAuthClient client = oAuthClientRepository.findByClientId(presignedUrl.getClientId())
                .orElseThrow(() -> new ClientNotFoundException(presignedUrl.getClientId()));

        boolean hasAccount = false;
        if (username != null && !username.isBlank()) {
            hasAccount = userRepository.existsByUsername(username);
        }

        return new PresignedUrlInfoResponse(
                client.getName(),
                client.getClientId(),
                presignedUrl.getRole(),
                hasAccount
        );
    }

    public PresignedRegistrationResponse registerViaPresignedUrl(PresignedRegistrationRequest request) {
        log.info("Registering via presigned URL, token: {}", request.token());

        PresignedRegistrationUrl presignedUrl = presignedRegistrationUrlRepository
                .findByTokenAndActiveTrue(request.token())
                .orElseThrow(() -> new InvalidPresignedTokenException(request.token()));

        OAuthClient client = oAuthClientRepository.findByClientId(presignedUrl.getClientId())
                .orElseThrow(() -> new ClientNotFoundException(presignedUrl.getClientId()));

        Optional<User> existingUser = userRepository.findByUsername(request.username());

        if (existingUser.isPresent()) {
            User user = existingUser.get();

            if (!passwordEncoder.matches(request.password(), user.getPassword())) {
                throw new IllegalArgumentException("Invalid credentials for existing user");
            }

            boolean alreadyHasRole = userClientRoleRepository
                    .existsByUserIdAndClientId(user.getId(), presignedUrl.getClientId());
            if (alreadyHasRole) {
                log.info("User {} already has a role for client {}", request.username(), presignedUrl.getClientId());
                return new PresignedRegistrationResponse(
                        "User already registered for this client",
                        buildLoginUrl(client.getClientId())
                );
            }

            addUserClientRole(user.getId(), presignedUrl.getClientId(), presignedUrl.getRole());
            log.info("Added role {} to existing user {} for client {}",
                    presignedUrl.getRole(), request.username(), presignedUrl.getClientId());
        } else {
            User newUser = User.builder()
                    .id(UUID.randomUUID())
                    .username(request.username())
                    .password(passwordEncoder.encode(request.password()))
                    .type(UserType.TYPE_PRESIGNED)
                    .enabled(true)
                    .forcePasswordChange(false)
                    .build();
            newUser = userRepository.save(newUser);

            addUserClientRole(newUser.getId(), presignedUrl.getClientId(), presignedUrl.getRole());
            log.info("Created new presigned user {} with role {} for client {}",
                    request.username(), presignedUrl.getRole(), presignedUrl.getClientId());
        }

        return new PresignedRegistrationResponse(
                "Registration successful",
                buildLoginUrl(client.getClientId())
        );
    }

    private void addUserClientRole(UUID userId, String clientId, String role) {
        UserClientRole userClientRole = UserClientRole.builder()
                .id(UUID.randomUUID())
                .userId(userId)
                .clientId(clientId)
                .role(role)
                .build();
        userClientRoleRepository.save(userClientRole);
    }

    private String buildLoginUrl(String clientId) {
        return "/oauth2/authorize?client_id=" + clientId;
    }
}
