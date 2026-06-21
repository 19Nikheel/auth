package com.authservice.service;

import com.authservice.dto.request.CreateClientRequest;
import com.authservice.dto.response.CreateClientResponse;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.enums.RoleSource;
import com.authservice.dto.mapper.ClientMapper;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.exception.ClientNotFoundException;
import com.authservice.exception.UnauthorizedClientAccessException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
@Transactional
public class ClientService {

    private final OAuthClientRepository oAuthClientRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;
    private final ClientMapper clientMapper;

    public CreateClientResponse createClient(CreateClientRequest request, UUID mauId) {
        log.info("Creating new OAuth client: {} by MAU: {}", request.name(), mauId);

        String clientId = UUID.randomUUID().toString();
        String rawClientSecret = UUID.randomUUID().toString();

        // Validate external role source configuration
        if (request.roleSource() == RoleSource.OWN_DB) {
            if (request.externalRoleApiUrl() == null || request.externalRoleApiUrl().isBlank()) {
                throw new IllegalArgumentException("External role API URL is required when roleSource is OWN_DB");
            }
            if (request.externalRoleApiKey() == null || request.externalRoleApiKey().isBlank()) {
                throw new IllegalArgumentException("External role API key is required when roleSource is OWN_DB");
            }
        }

        // Validate defined roles limit
        if (request.definedRoles() != null && request.definedRoles().size() > 15) {
            throw new IllegalArgumentException("A client can have at most 15 defined roles");
        }

        // Build and save OAuthClient entity
        OAuthClient oAuthClient = clientMapper.fromCreateRequest(request);
        oAuthClient.setClientId(clientId);
        oAuthClient.setClientSecret(passwordEncoder.encode(rawClientSecret));
        oAuthClient.setCreatedByMauId(mauId);
        oAuthClientRepository.save(oAuthClient);

        // Register with Spring Authorization Server
        RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode(rawClientSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantTypes(grantTypes -> {
                    if (request.grantTypes() != null) {
                        request.grantTypes().forEach(gt ->
                                grantTypes.add(new AuthorizationGrantType(gt)));
                    }
                })
                .redirectUris(uris -> {
                    if (request.redirectUris() != null) {
                        uris.addAll(request.redirectUris());
                    }
                })
                .scopes(scopes -> {
                    if (request.scopes() != null) {
                        scopes.addAll(request.scopes());
                    }
                })
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(true)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofSeconds(request.tokenExpirySeconds()))
                        .refreshTokenTimeToLive(Duration.ofSeconds(request.refreshTokenExpirySeconds()))
                        .reuseRefreshTokens(!request.refreshTokenRotation())
                        .build())
                .build();

        registeredClientRepository.save(registeredClient);

        log.info("OAuth client created successfully: clientId={}", clientId);
        return clientMapper.toCreateResponse(oAuthClient, rawClientSecret, "Client created successfully");
    }

    @Transactional(readOnly = true)
    public OAuthClient validateMauOwnsClient(UUID mauId, String clientId) {
        OAuthClient client = oAuthClientRepository.findByClientId(clientId)
                .orElseThrow(() -> new ClientNotFoundException(clientId));

        if (!client.getCreatedByMauId().equals(mauId)) {
            throw new UnauthorizedClientAccessException(
                    "MAU " + mauId + " does not own client " + clientId);
        }

        return client;
    }
}
