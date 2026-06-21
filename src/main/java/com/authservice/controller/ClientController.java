package com.authservice.controller;

import com.authservice.dto.request.BulkExternalApiRequest;
import com.authservice.dto.request.ClientUserRegistrationRequest;
import com.authservice.dto.request.CreateClientRequest;
import com.authservice.dto.request.CreatePresignedUrlRequest;
import com.authservice.dto.response.BulkRegistrationResponse;
import com.authservice.dto.response.CreateClientResponse;
import com.authservice.dto.response.CreatePresignedUrlResponse;
import com.authservice.dto.response.RegistrationResponse;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.entity.RefreshToken;
import com.authservice.domain.entity.User;
import com.authservice.domain.enums.UserType;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.domain.repository.RefreshTokenRepository;
import com.authservice.domain.repository.UserRepository;
import com.authservice.exception.UnauthorizedClientAccessException;
import com.authservice.security.CustomUserDetails;
import com.authservice.service.BulkUserService;
import com.authservice.service.ClientService;
import com.authservice.service.PresignedUrlService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/auth/clients")
@RequiredArgsConstructor
@Slf4j
public class ClientController {

    private final ClientService clientService;
    private final BulkUserService bulkUserService;
    private final PresignedUrlService presignedUrlService;
    private final UserRepository userRepository;
    private final OAuthClientRepository oAuthClientRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RegisteredClientRepository registeredClientRepository;

    // ─── Dashboard API: Current User Info ────────────────────────────
    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> getCurrentUser(Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("username", user.getUsername());
        info.put("userType", user.getType().name());
        info.put("userId", user.getId().toString());
        return ResponseEntity.ok(info);
    }

    // ─── Dashboard API: List My Clients ──────────────────────────────
    @GetMapping
    public ResponseEntity<List<Map<String, Object>>> listClients(Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        List<OAuthClient> clients = oAuthClientRepository.findAllByCreatedByMauId(user.getId());

        List<Map<String, Object>> result = clients.stream().map(c -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", c.getId().toString());
            m.put("clientId", c.getClientId());
            m.put("name", c.getName());
            m.put("description", c.getDescription());
            m.put("redirectUris", c.getRedirectUris());
            m.put("scopes", c.getScopes());
            m.put("grantTypes", c.getGrantTypes());
            m.put("deviceVerification", c.isDeviceVerification());
            m.put("refreshTokenRotation", c.isRefreshTokenRotation());
            m.put("reuseExpiryOnRotation", c.isReuseExpiryOnRotation());
            m.put("tokenExpirySeconds", c.getTokenExpirySeconds());
            m.put("refreshTokenExpirySeconds", c.getRefreshTokenExpirySeconds());
            m.put("roleSource", c.getRoleSource().name());
            m.put("createdAt", c.getCreatedAt() != null ? c.getCreatedAt().toString() : null);
            return m;
        }).collect(Collectors.toList());

        return ResponseEntity.ok(result);
    }

    // ─── Dashboard API: List Active Tokens ───────────────────────────
    @GetMapping("/tokens")
    public ResponseEntity<List<Map<String, Object>>> listActiveTokens(Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        List<OAuthClient> clients = oAuthClientRepository.findAllByCreatedByMauId(user.getId());

        if (clients.isEmpty()) {
            return ResponseEntity.ok(Collections.emptyList());
        }

        // Collect all possible registered client internal IDs for these clientIds
        Set<String> registeredClientIds = new HashSet<>();
        Map<String, String> internalToClientId = new HashMap<>();
        Map<String, String> clientIdToName = new HashMap<>();

        for (OAuthClient c : clients) {
            clientIdToName.put(c.getClientId(), c.getName());
            // The RefreshToken stores the registered client's internal ID,
            // so we need to look up each one
            RegisteredClient rc = registeredClientRepository.findByClientId(c.getClientId());
            if (rc != null) {
                registeredClientIds.add(rc.getId());
                internalToClientId.put(rc.getId(), c.getClientId());
            }
            // Also add the raw clientId in case it was stored directly
            registeredClientIds.add(c.getClientId());
            internalToClientId.put(c.getClientId(), c.getClientId());
        }

        List<RefreshToken> tokens = refreshTokenRepository.findAllByClientIdInAndRevokedFalse(registeredClientIds);

        List<Map<String, Object>> result = tokens.stream().map(t -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("tokenId", t.getId().toString());
            m.put("username", t.getUser() != null ? t.getUser().getUsername() : "unknown");
            m.put("deviceId", t.getDeviceId());

            // Resolve the user-facing client ID/name
            String resolvedClientId = internalToClientId.getOrDefault(t.getClientId(), t.getClientId());
            m.put("clientId", resolvedClientId);
            m.put("clientName", clientIdToName.getOrDefault(resolvedClientId, resolvedClientId));

            m.put("createdAt", t.getCreatedAt() != null ? t.getCreatedAt().toString() : null);
            m.put("expiresAt", t.getExpiresAt() != null ? t.getExpiresAt().toString() : null);
            m.put("expired", t.getExpiresAt() != null && t.getExpiresAt().isBefore(Instant.now()));
            return m;
        }).collect(Collectors.toList());

        return ResponseEntity.ok(result);
    }

    // ─── Dashboard API: Revoke a Token ───────────────────────────────
    @PostMapping("/tokens/revoke")
    public ResponseEntity<Map<String, String>> revokeToken(
            @RequestBody Map<String, String> body,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        String tokenId = body.get("tokenId");
        if (tokenId == null || tokenId.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "tokenId is required"));
        }

        UUID tokenUUID;
        try {
            tokenUUID = UUID.fromString(tokenId);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid tokenId format"));
        }

        Optional<RefreshToken> rtOpt = refreshTokenRepository.findById(tokenUUID);
        if (rtOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Token not found"));
        }

        RefreshToken rt = rtOpt.get();

        // Verify the MAU owns the client that issued this token
        List<OAuthClient> mauClients = oAuthClientRepository.findAllByCreatedByMauId(user.getId());
        Set<String> ownedClientIds = new HashSet<>();
        for (OAuthClient c : mauClients) {
            ownedClientIds.add(c.getClientId());
            RegisteredClient rc = registeredClientRepository.findByClientId(c.getClientId());
            if (rc != null) {
                ownedClientIds.add(rc.getId());
            }
        }

        if (!ownedClientIds.contains(rt.getClientId())) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "You do not own the client that issued this token"));
        }

        refreshTokenRepository.revokeById(tokenUUID);
        log.info("MAU '{}' revoked refresh token {} for user '{}' on device '{}'",
                user.getUsername(), tokenId,
                rt.getUser() != null ? rt.getUser().getUsername() : "unknown",
                rt.getDeviceId());

        return ResponseEntity.ok(Map.of("message", "Token revoked successfully"));
    }

    // ─── Original Endpoints ──────────────────────────────────────────
    @PostMapping
    public ResponseEntity<CreateClientResponse> createClient(
            @Valid @RequestBody CreateClientRequest request,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        CreateClientResponse response = clientService.createClient(request, user.getId());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/{clientId}/users")
    public ResponseEntity<RegistrationResponse> registerSingleClientUser(
            @PathVariable String clientId,
            @Valid @RequestBody ClientUserRegistrationRequest request,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        RegistrationResponse response = bulkUserService.registerSingleClientUser(
                clientId, request, user.getId());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/{clientId}/users/bulk/excel")
    public ResponseEntity<BulkRegistrationResponse> bulkRegisterFromExcel(
            @PathVariable String clientId,
            @RequestParam("file") MultipartFile file,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        BulkRegistrationResponse response = bulkUserService.bulkRegisterFromExcel(
                clientId, file, user.getId());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/{clientId}/users/bulk/external")
    public ResponseEntity<BulkRegistrationResponse> bulkRegisterFromExternalApi(
            @PathVariable String clientId,
            @Valid @RequestBody BulkExternalApiRequest request,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        BulkRegistrationResponse response = bulkUserService.bulkRegisterFromExternalApi(
                clientId, request, user.getId());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/{clientId}/presigned-urls")
    public ResponseEntity<CreatePresignedUrlResponse> createPresignedUrl(
            @PathVariable String clientId,
            @Valid @RequestBody CreatePresignedUrlRequest request,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        CreatePresignedUrlResponse response = presignedUrlService.createPresignedUrl(
                clientId, request, user.getId());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @DeleteMapping("/{clientId}/presigned-urls/{token}")
    public ResponseEntity<Void> deactivatePresignedUrl(
            @PathVariable String clientId,
            @PathVariable String token,
            Authentication authentication) {
        User user = resolveAndValidateMauUser(authentication);
        presignedUrlService.deactivatePresignedUrl(clientId, token, user.getId());
        return ResponseEntity.noContent().build();
    }

    // ─── Helpers ─────────────────────────────────────────────────────
    private User resolveAndValidateMauUser(Authentication authentication) {
        if (authentication == null) {
            throw new UnauthorizedClientAccessException("Authentication required");
        }

        String username;
        Object principal = authentication.getPrincipal();
        if (principal instanceof CustomUserDetails userDetails) {
            username = userDetails.getUsername();
        } else if (principal instanceof Jwt jwt) {
            username = jwt.getSubject();
        } else {
            username = authentication.getName();
        }

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UnauthorizedClientAccessException("User not found: " + username));

        if (user.getType() != UserType.TYPE_MAU) {
            throw new UnauthorizedClientAccessException(
                    "Only MAU users can access client management endpoints");
        }

        return user;
    }
}
