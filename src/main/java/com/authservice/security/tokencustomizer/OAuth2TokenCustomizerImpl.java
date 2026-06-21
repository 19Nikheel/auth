package com.authservice.security.tokencustomizer;

import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.entity.User;
import com.authservice.domain.enums.UserType;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.domain.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.stereotype.Component;

import java.util.List;

@Slf4j
@Component
@RequiredArgsConstructor
public class OAuth2TokenCustomizerImpl implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private final UserRepository userRepository;
    private final OAuthClientRepository oAuthClientRepository;
    private final RoleProviderFactory roleProviderFactory;

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;
        }

        String username = context.getPrincipal().getName();
        String clientId = context.getRegisteredClient().getClientId();

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> {
                    log.error("User '{}' not found during token customization", username);
                    return new OAuth2AuthenticationException(
                            new OAuth2Error("server_error", "User not found", null));
                });

        OAuthClient oAuthClient = oAuthClientRepository.findByClientId(clientId)
                .orElseThrow(() -> {
                    log.error("OAuth client '{}' not found during token customization", clientId);
                    return new OAuth2AuthenticationException(
                            new OAuth2Error("server_error", "Client not found", null));
                });

        // TYPE_CLIENT_ONLY restriction: only the assigned client is allowed
        if (user.getType() == UserType.TYPE_CLIENT_ONLY) {
            if (user.getAllowedClientId() == null || !user.getAllowedClientId().equals(clientId)) {
                log.warn("Client-only user '{}' attempted token for client '{}' but is restricted to '{}'",
                        username, clientId, user.getAllowedClientId());
                throw new OAuth2AuthenticationException(
                        new OAuth2Error("access_denied",
                                "User is not authorized for this client application", null));
            }
        }

        // Flag forced password change
        if (user.isForcePasswordChange()) {
            context.getClaims().claim("force_password_change", true);
        }

        // Resolve roles via the appropriate provider
        RoleProvider roleProvider = roleProviderFactory.getProvider(oAuthClient);
        List<String> roles = roleProvider.getRoles(username, user.getId(), oAuthClient);

        // Fallback to base role if configured and roles are empty
        if ((roles == null || roles.isEmpty()) && oAuthClient.isEnableBaseRole()) {
            roles = List.of("OAUTH_USER");
        }

        // Deny token if no roles are available
        if (roles == null || roles.isEmpty()) {
            log.warn("No roles assigned for user '{}' on client '{}'", username, clientId);
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("no_role_assigned",
                            "No roles are assigned for this user on the requested client", null));
        }

        // Add custom claims to the JWT
        context.getClaims().claim("roles", roles);
        context.getClaims().claim("client_id", clientId);
        context.getClaims().claim("user_type", user.getType().name());

        // Extract device_id from authorization and add to claims
        org.springframework.security.oauth2.server.authorization.OAuth2Authorization authorization = context.getAuthorization();
        if (authorization != null) {
            String deviceId = authorization.getAttribute("device_id");
            if (deviceId != null) {
                context.getClaims().claim("device_id", deviceId);
            }
        }

        log.debug("Token customized for user '{}' on client '{}' with roles: {}", username, clientId, roles);
    }
}
