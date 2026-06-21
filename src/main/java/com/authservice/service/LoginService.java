package com.authservice.service;

import com.authservice.domain.entity.RefreshToken;
import com.authservice.domain.entity.User;
import com.authservice.domain.enums.UserType;
import com.authservice.domain.repository.RefreshTokenRepository;
import com.authservice.domain.repository.UserClientRoleRepository;
import com.authservice.domain.repository.UserRepository;
import com.authservice.dto.request.LoginRequest;
import com.authservice.dto.response.LoginResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class LoginService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserClientRoleRepository userClientRoleRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtEncoder jwtEncoder;

    @Transactional
    public LoginResult authenticate(LoginRequest request) {
        log.info("Authenticating login request for user: {}", request.username());

        User user = userRepository.findByUsername(request.username())
                .orElseThrow(() -> new BadCredentialsException("Invalid username or password"));

        if (!user.isEnabled()) {
            throw new BadCredentialsException("User account is disabled");
        }

        if (!passwordEncoder.matches(request.password(), user.getPassword())) {
            throw new BadCredentialsException("Invalid username or password");
        }

        String clientId = request.clientId() != null && !request.clientId().isBlank()
                ? request.clientId()
                : "main-app";

        Instant now = Instant.now();
        Instant accessExpiry = now.plus(Duration.ofHours(1));
        Instant refreshExpiry = now.plus(Duration.ofDays(1));

        // Resolve roles
        List<String> roles = new ArrayList<>(userClientRoleRepository.findRolesByUserIdAndClientId(user.getId(), clientId));
        if (roles.isEmpty() && user.getType() == UserType.TYPE_MAU) {
            roles.add("MAU");
        }
        if (roles.isEmpty()) {
            roles.add("OAUTH_USER");
        }

        // Generate JWT Access Token claims
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("http://localhost:9000")
                .subject(user.getUsername())
                .issuedAt(now)
                .expiresAt(accessExpiry)
                .claim("roles", roles)
                .claim("client_id", clientId)
                .claim("user_type", user.getType().name())
                .claim("device_id", request.deviceId())
                .claim("force_password_change", user.isForcePasswordChange())
                .build();

        String accessToken = jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();

        // Generate Refresh Token
        String refreshTokenValue = UUID.randomUUID().toString();

        // Check and rotate existing token for user + device in DB
        Optional<RefreshToken> existingOpt = refreshTokenRepository.findByUserIdAndDeviceId(user.getId(), request.deviceId());
        if (existingOpt.isPresent()) {
            RefreshToken existing = existingOpt.get();
            existing.setV3(existing.getV2());
            existing.setV2(existing.getV1());
            existing.setV1(existing.getCurrentJti());
            existing.setCurrentJti(refreshTokenValue);
            existing.setExpiresAt(refreshExpiry);
            existing.setScopes(String.join(",", roles));
            refreshTokenRepository.save(existing);
            log.info("Rotated refresh token in-memory for user '{}' on device '{}' during login", user.getUsername(), request.deviceId());
        } else {
            // Save new refresh token
            RefreshToken rt = RefreshToken.builder()
                    .currentJti(refreshTokenValue)
                    .deviceId(request.deviceId())
                    .user(user)
                    .clientId(clientId)
                    .scopes(String.join(",", roles))
                    .expiresAt(refreshExpiry)
                    .createdAt(now)
                    .revoked(false)
                    .build();
            refreshTokenRepository.save(rt);
            log.info("Saved new refresh token for user '{}' on device '{}' during login", user.getUsername(), request.deviceId());
        }

        LoginResponse responseDto = new LoginResponse(
                roles,
                user.getType().name(),
                user.isForcePasswordChange(),
                "Login successful"
        );

        return new LoginResult(accessToken, refreshTokenValue, responseDto);
    }
}
