package com.authservice.config;

import com.authservice.domain.entity.RefreshToken;
import com.authservice.domain.entity.User;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.domain.repository.RefreshTokenRepository;
import com.authservice.domain.repository.UserRepository;
import com.authservice.security.CustomUserDetails;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@Slf4j
@Service
public class HybridOAuth2AuthorizationService implements OAuth2AuthorizationService {

    private static final String AUTH_KEY = "oauth2:auth:";
    private static final String TOKEN_KEY = "oauth2:token:";
    private static final Duration TTL = Duration.ofMinutes(10);

    private final StringRedisTemplate redisTemplate;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final ObjectMapper objectMapper;
    private final OAuthClientRepository oAuthClientRepository;

    public HybridOAuth2AuthorizationService(
            StringRedisTemplate redisTemplate,
            RefreshTokenRepository refreshTokenRepository,
            UserRepository userRepository,
            RegisteredClientRepository registeredClientRepository,
            ObjectMapper objectMapper,
            OAuthClientRepository oAuthClientRepository) {
        this.redisTemplate = redisTemplate;
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.registeredClientRepository = registeredClientRepository;
        this.objectMapper = objectMapper;
        this.oAuthClientRepository = oAuthClientRepository;
    }

    @Override
    @Transactional
    public void save(OAuth2Authorization authorization) {
        OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
        if (refreshToken != null) {
            // Long-lived data containing a refresh token goes to PostgreSQL
            saveToDb(authorization, refreshToken);
            // Clean up temporary short-lived code / state data in Redis
            removeFromRedis(authorization);
        } else {
            // Short-lived data (pending auth, auth code phase) goes to Redis
            saveToRedis(authorization);
        }
    }

    @Override
    @Transactional
    public void remove(OAuth2Authorization authorization) {
        removeFromRedis(authorization);

        String username = authorization.getPrincipalName();
        String deviceId = (String) authorization.getAttribute("device_id");
        if (deviceId == null) {
            deviceId = getDeviceIdFromCurrentRequest();
        }
        if (deviceId != null) {
            final String finalDeviceId = deviceId;
            userRepository.findByUsername(username).ifPresent(user -> {
                refreshTokenRepository.findByUserIdAndDeviceId(user.getId(), finalDeviceId)
                        .ifPresent(refreshTokenRepository::delete);
                log.info("Removed refresh token for user '{}' on device '{}' from PostgreSQL", username, finalDeviceId);
            });
        }
    }

    @Override
    @Transactional(readOnly = true)
    @Nullable
    public OAuth2Authorization findById(String id) {
        // 1. Try Redis lookup first
        Map<Object, Object> data = redisTemplate.opsForHash().entries(AUTH_KEY + id);
        if (data != null && !data.isEmpty()) {
            return deserializeRedis(data);
        }
        // 2. Try DB lookup
        try {
            return refreshTokenRepository.findById(UUID.fromString(id))
                    .map(this::reconstructAuthorizationFromDb)
                    .orElse(null);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    @Override
    @Transactional
    @Nullable
    public OAuth2Authorization findByToken(String token, @Nullable OAuth2TokenType tokenType) {
        // 1. Check Redis first if searching for code or state
        if (tokenType == null ||
                OAuth2ParameterNames.CODE.equals(tokenType.getValue()) ||
                "state".equals(tokenType.getValue())) {

            List<String> keys;
            if (tokenType == null) {
                keys = List.of(
                        TOKEN_KEY + "code:" + token,
                        TOKEN_KEY + "state:" + token
                );
            } else {
                keys = List.of(TOKEN_KEY + tokenType.getValue() + ":" + token);
            }

            for (String key : keys) {
                String authId = redisTemplate.opsForValue().get(key);
                if (authId != null) {
                    OAuth2Authorization auth = findById(authId);
                    if (auth != null) {
                        return auth;
                    }
                }
            }
        }

        // 2. Check PostgreSQL if searching for refresh token
        if (tokenType == null || OAuth2TokenType.REFRESH_TOKEN.equals(tokenType)) {
            // Find active token by current JTI
            Optional<RefreshToken> rtOpt = refreshTokenRepository.findByCurrentJti(token);
            if (rtOpt.isPresent()) {
                RefreshToken rt = rtOpt.get();
                if (rt.isRevoked()) {
                    log.warn("Lookup failed: refresh token is revoked: {}", token);
                    return null;
                }
                if (rt.getExpiresAt().isBefore(Instant.now())) {
                    log.warn("Lookup failed: refresh token is expired: {}", token);
                    return null;
                }

                // Device validation checking for refresh token
                String requestDeviceId = getDeviceIdFromCurrentRequest();
                if (rt.getDeviceId() != null && !rt.getDeviceId().equals("unknown-device")) {
                    if (requestDeviceId == null || !requestDeviceId.equals(rt.getDeviceId())) {
                        log.warn("Device validation failed for refresh token. Token device_id: '{}', Request device_id: '{}'",
                                rt.getDeviceId(), requestDeviceId);
                        return null;
                    }
                }

                return reconstructAuthorizationFromDb(rt);
            }

            // Replay detection check on past JTIs
            Optional<RefreshToken> pastRtOpt = refreshTokenRepository.findByPastJti(token);
            if (pastRtOpt.isPresent()) {
                RefreshToken pastRt = pastRtOpt.get();
                log.error("REPLAY ATTACK DETECTED for user '{}' on device '{}'. Revoking current active token.",
                        pastRt.getUser().getUsername(), pastRt.getDeviceId());
                refreshTokenRepository.revokeById(pastRt.getId());
                return null;
            }
        }

        return null;
    }

    private void saveToDb(OAuth2Authorization authorization, OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken) {
        String username = authorization.getPrincipalName();
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + username));

        String deviceId = (String) authorization.getAttribute("device_id");
        if (deviceId == null) {
            deviceId = getDeviceIdFromCurrentRequest();
        }
        if (deviceId == null) {
            deviceId = "unknown-device";
        }

        String tokenValue = refreshToken.getToken().getTokenValue();
        Instant expiresAt = refreshToken.getToken().getExpiresAt();
        Instant issuedAt = refreshToken.getToken().getIssuedAt();
        String scopes = String.join(",", authorization.getAuthorizedScopes());

        Optional<RefreshToken> existingOpt = refreshTokenRepository.findByUserIdAndDeviceId(user.getId(), deviceId);
        Instant finalExpiresAt = expiresAt;
        if (existingOpt.isPresent()) {
            RefreshToken existing = existingOpt.get();
            String oldJti = existing.getCurrentJti();
            log.info("saveToDb: found existing token. oldJti: {}, client_id: {}, deviceId: {}", oldJti, authorization.getRegisteredClientId(), deviceId);

            boolean reuseExpiry = false;
            String registeredClientId = authorization.getRegisteredClientId();
            org.springframework.security.oauth2.server.authorization.client.RegisteredClient regClient = registeredClientRepository.findById(registeredClientId);
            String actualClientId = regClient != null ? regClient.getClientId() : registeredClientId;

            if (!"main-app".equals(actualClientId)) {
                com.authservice.domain.entity.OAuthClient client = oAuthClientRepository.findByClientId(actualClientId).orElse(null);
                if (client != null) {
                    reuseExpiry = client.isReuseExpiryOnRotation();
                    log.info("saveToDb: resolved client '{}'. reuseExpiryOnRotation: {}", actualClientId, reuseExpiry);
                } else {
                    log.warn("saveToDb: client '{}' not found in repo", actualClientId);
                }
            }

            if (reuseExpiry) {
                finalExpiresAt = existing.getExpiresAt();
                log.info("saveToDb: reusing original expiry: {}", finalExpiresAt);
            }

            if (!oldJti.equals(tokenValue)) {
                // Perform versioned shift rotation
                existing.setV3(existing.getV2());
                existing.setV2(existing.getV1());
                existing.setV1(oldJti);
                existing.setCurrentJti(tokenValue);
                existing.setExpiresAt(finalExpiresAt);
                existing.setScopes(scopes);
                refreshTokenRepository.save(existing);
                log.info("Rotated refresh token in-memory for user '{}' on device '{}'. Old JTI: {}, New JTI: {}",
                        username, deviceId, oldJti, tokenValue);
            } else {
                existing.setExpiresAt(finalExpiresAt);
                existing.setScopes(scopes);
                refreshTokenRepository.save(existing);
            }
        } else {
            // Save new row
            RefreshToken newRecord = RefreshToken.builder()
                    .id(UUID.fromString(authorization.getId()))
                    .currentJti(tokenValue)
                    .deviceId(deviceId)
                    .user(user)
                    .clientId(authorization.getRegisteredClientId())
                    .scopes(scopes)
                    .expiresAt(expiresAt)
                    .createdAt(issuedAt != null ? issuedAt : Instant.now())
                    .revoked(false)
                    .build();
            refreshTokenRepository.save(newRecord);
            log.info("Saved new refresh token record for user '{}' on device '{}'", username, deviceId);
        }
    }

    private void saveToRedis(OAuth2Authorization authorization) {
        Map<String, String> data = new HashMap<>();

        data.put("id", authorization.getId());
        data.put("registeredClientId", authorization.getRegisteredClientId());
        data.put("principalName", authorization.getPrincipalName());
        data.put("grantType", authorization.getAuthorizationGrantType().getValue());
        data.put("scopes", String.join(",", authorization.getAuthorizedScopes()));

        String deviceId = (String) authorization.getAttribute("device_id");
        if (deviceId == null) {
            deviceId = getDeviceIdFromCurrentRequest();
        }
        if (deviceId != null) {
            data.put("deviceId", deviceId);
        }

        // Auth Code
        OAuth2Authorization.Token<OAuth2AuthorizationCode> code =
                authorization.getToken(OAuth2AuthorizationCode.class);
        if (code != null) {
            data.put("code.value", code.getToken().getTokenValue());
            data.put("code.issuedAt", code.getToken().getIssuedAt().toString());
            data.put("code.expiresAt", code.getToken().getExpiresAt().toString());
            data.put("code.invalidated", String.valueOf(
                    Boolean.TRUE.equals(code.getMetadata(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME))));
        }

        // Principal serialization
        Authentication principal = authorization.getAttribute(Principal.class.getName());
        if (principal != null) {
            data.put("principal.name", principal.getName());
            data.put("principal.authenticated", String.valueOf(principal.isAuthenticated()));
            data.put("principal.authorities", principal.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .collect(Collectors.joining(",")));

            if (principal.getPrincipal() instanceof CustomUserDetails customUser) {
                if (customUser.getId() != null)
                    data.put("principal.id", customUser.getId().toString());
                if (customUser.getUserType() != null)
                    data.put("principal.userType", customUser.getUserType().name());
                if (customUser.getAllowedClientId() != null)
                    data.put("principal.allowedClientId", customUser.getAllowedClientId());
                data.put("principal.forcePasswordChange", String.valueOf(customUser.isForcePasswordChange()));
                data.put("principal.enabled", String.valueOf(customUser.isEnabled()));
            }
        }

        // Request parameters
        OAuth2AuthorizationRequest authRequest =
                authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
        if (authRequest != null) {
            data.put("authRequest.authorizationUri", authRequest.getAuthorizationUri());
            data.put("authRequest.clientId", authRequest.getClientId());
            data.put("authRequest.redirectUri", authRequest.getRedirectUri() != null
                    ? authRequest.getRedirectUri() : "");
            data.put("authRequest.scopes", String.join(",", authRequest.getScopes()));
            data.put("authRequest.state", authRequest.getState() != null ? authRequest.getState() : "");
            data.put("authRequest.grantType", authRequest.getGrantType().getValue());
            data.put("authRequest.responseType", authRequest.getResponseType().getValue());
            try {
                data.put("authRequest.additionalParams",
                        objectMapper.writeValueAsString(authRequest.getAdditionalParameters()));
            } catch (Exception ignored) {}
        }

        String state = (String) authorization.getAttribute(OAuth2ParameterNames.STATE);
        if (state != null) {
            data.put("state", state);
        }

        String idKey = AUTH_KEY + authorization.getId();
        redisTemplate.opsForHash().putAll(idKey, data);
        redisTemplate.expire(idKey, TTL);

        if (code != null) {
            saveTokenLookup("code", code.getToken().getTokenValue(), authorization.getId());
        }
        if (state != null) {
            saveTokenLookup("state", state, authorization.getId());
        }
    }

    private void removeFromRedis(OAuth2Authorization authorization) {
        try {
            String idKey = AUTH_KEY + authorization.getId();
            redisTemplate.delete(idKey);

            OAuth2Authorization.Token<OAuth2AuthorizationCode> code =
                    authorization.getToken(OAuth2AuthorizationCode.class);
            if (code != null) {
                redisTemplate.delete(TOKEN_KEY + "code:" + code.getToken().getTokenValue());
            }

            String state = (String) authorization.getAttribute(OAuth2ParameterNames.STATE);
            if (state != null) {
                redisTemplate.delete(TOKEN_KEY + "state:" + state);
            }
        } catch (Exception e) {
            log.error("Failed to remove auth keys from Redis", e);
        }
    }

    private OAuth2Authorization reconstructAuthorizationFromDb(RefreshToken rt) {
        User user = rt.getUser();

        // Reconstruct user context
        List<SimpleGrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_USER"));
        CustomUserDetails customUserDetails = new CustomUserDetails(user);
        UsernamePasswordAuthenticationToken principal =
                new UsernamePasswordAuthenticationToken(customUserDetails, null, authorities);

        // Fetch client application
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(rt.getClientId());
        if (registeredClient == null) {
            registeredClient = registeredClientRepository.findById(rt.getClientId());
        }
        if (registeredClient == null) {
            // Fallback shell RegisteredClient
            registeredClient = RegisteredClient.withId(rt.getClientId())
                    .clientId(rt.getClientId())
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                    .redirectUri("http://placeholder")
                    .build();
        }

        // Rebuild OAuth2Authorization
        OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(registeredClient)
                .id(rt.getId().toString())
                .principalName(user.getUsername())
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .authorizedScopes(rt.getScopes() != null ? Set.of(rt.getScopes().split(",")) : Collections.emptySet())
                .attribute(Principal.class.getName(), principal)
                .attribute("device_id", rt.getDeviceId());

        // Attach refresh token
        OAuth2RefreshToken refreshToken = new OAuth2RefreshToken(
                rt.getCurrentJti(),
                rt.getCreatedAt(),
                rt.getExpiresAt()
        );
        builder.token(refreshToken, metadata -> metadata.put(
                OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, false));

        return builder.build();
    }

    private OAuth2Authorization deserializeRedis(Map<Object, Object> data) {
        String principalName = get(data, "principal.name");
        String authoritiesStr = get(data, "principal.authorities");
        List<SimpleGrantedAuthority> authorities =
                (authoritiesStr != null && !authoritiesStr.isEmpty())
                        ? Arrays.stream(authoritiesStr.split(","))
                        .map(SimpleGrantedAuthority::new)
                        .toList()
                        : Collections.emptyList();

        String principalIdStr = get(data, "principal.id");
        UUID principalId = principalIdStr != null ? UUID.fromString(principalIdStr) : null;
        String userTypeStr = get(data, "principal.userType");
        String allowedClientId = get(data, "principal.allowedClientId");
        boolean forcePasswordChange = Boolean.parseBoolean(get(data, "principal.forcePasswordChange"));
        boolean enabled = Boolean.parseBoolean(get(data, "principal.enabled"));

        User user = User.builder()
                .id(principalId)
                .username(principalName)
                .type(userTypeStr != null ? com.authservice.domain.enums.UserType.valueOf(userTypeStr) : null)
                .allowedClientId(allowedClientId)
                .forcePasswordChange(forcePasswordChange)
                .enabled(enabled)
                .build();
        CustomUserDetails customUserDetails = new CustomUserDetails(user);

        UsernamePasswordAuthenticationToken principal =
                new UsernamePasswordAuthenticationToken(customUserDetails, null, authorities);

        OAuth2AuthorizationRequest authRequest = null;
        if (data.containsKey("authRequest.clientId")) {
            Map<String, Object> additionalParams = new HashMap<>();
            try {
                String paramsJson = get(data, "authRequest.additionalParams");
                if (paramsJson != null) {
                    additionalParams = objectMapper.readValue(
                            paramsJson, new TypeReference<Map<String, Object>>() {});
                }
            } catch (Exception ignored) {}

            authRequest = OAuth2AuthorizationRequest.authorizationCode()
                    .authorizationUri(get(data, "authRequest.authorizationUri"))
                    .clientId(get(data, "authRequest.clientId"))
                    .redirectUri(get(data, "authRequest.redirectUri"))
                    .scopes(splitToSet(get(data, "authRequest.scopes")))
                    .state(get(data, "authRequest.state"))
                    .additionalParameters(additionalParams)
                    .build();
        }

        String registeredClientId = get(data, "registeredClientId");
        RegisteredClient registeredClient = registeredClientRepository.findById(registeredClientId);
        if (registeredClient == null) {
            registeredClient = RegisteredClient.withId(registeredClientId)
                    .clientId(get(data, "authRequest.clientId") != null ? get(data, "authRequest.clientId") : registeredClientId)
                    .authorizationGrantType(new AuthorizationGrantType(get(data, "grantType")))
                    .redirectUri(get(data, "authRequest.redirectUri") != null
                            ? get(data, "authRequest.redirectUri")
                            : "http://placeholder")
                    .build();
        }

        OAuth2Authorization.Builder builder = OAuth2Authorization
                .withRegisteredClient(registeredClient)
                .id(get(data, "id"))
                .principalName(principalName)
                .authorizationGrantType(new AuthorizationGrantType(get(data, "grantType")))
                .authorizedScopes(splitToSet(get(data, "scopes")))
                .attribute(Principal.class.getName(), principal);

        if (authRequest != null) {
            builder.attribute(OAuth2AuthorizationRequest.class.getName(), authRequest);
        }

        String state = get(data, "state");
        if (state != null) {
            builder.attribute(OAuth2ParameterNames.STATE, state);
        }

        String deviceId = get(data, "deviceId");
        if (deviceId != null) {
            builder.attribute("device_id", deviceId);
        }

        if (data.containsKey("code.value")) {
            OAuth2AuthorizationCode code = new OAuth2AuthorizationCode(
                    get(data, "code.value"),
                    Instant.parse(get(data, "code.issuedAt")),
                    Instant.parse(get(data, "code.expiresAt"))
            );
            builder.token(code, metadata -> metadata.put(
                    OAuth2Authorization.Token.INVALIDATED_METADATA_NAME,
                    Boolean.parseBoolean(get(data, "code.invalidated"))));
        }

        return builder.build();
    }

    private void saveTokenLookup(String type, String tokenValue, String authId) {
        if (tokenValue == null) return;
        redisTemplate.opsForValue().set(TOKEN_KEY + type + ":" + tokenValue, authId, TTL);
    }

    @Nullable
    private String getDeviceIdFromCurrentRequest() {
        try {
            RequestAttributes requestAttributes = RequestContextHolder.getRequestAttributes();
            if (requestAttributes instanceof ServletRequestAttributes servletRequestAttributes) {
                HttpServletRequest request = servletRequestAttributes.getRequest();
                String deviceId = request.getHeader("X-Device-Id");
                if (deviceId == null) {
                    deviceId = request.getParameter("device_id");
                }
                return deviceId;
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static String get(Map<Object, Object> data, String key) {
        Object val = data.get(key);
        return val != null ? val.toString() : null;
    }

    private static Set<String> splitToSet(String value) {
        if (value == null || value.isEmpty()) return Collections.emptySet();
        return new HashSet<>(Arrays.asList(value.split(",")));
    }
}
