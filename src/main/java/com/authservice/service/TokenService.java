package com.authservice.service;

import com.authservice.dto.request.CallbackRequest;
import com.authservice.dto.response.TokenResponse;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.exception.ClientNotFoundException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;

import java.text.ParseException;
import java.util.Collections;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class TokenService {

    private final WebClient webClient;
    private final OAuthClientRepository oAuthClientRepository;
    private final org.springframework.core.env.Environment environment;

    public TokenResponse handleCallback(CallbackRequest request, HttpServletResponse response) {
        log.info("Handling OAuth callback for clientId: {}", request.clientId());

        OAuthClient client = oAuthClientRepository.findByClientId(request.clientId())
                .orElseThrow(() -> new ClientNotFoundException(request.clientId()));

        MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
        formData.add("grant_type", "authorization_code");
        formData.add("code", request.code());
        formData.add("redirect_uri", request.redirectUri());
        formData.add("client_id", request.clientId());
        formData.add("code_verifier", request.codeVerifier());

        String tokenEndpoint = environment.getProperty("authservice.token-endpoint", "http://localhost:9000/oauth2/token");

        @SuppressWarnings("unchecked")
        Map<String, Object> tokenResponse = webClient.post()
                .uri(tokenEndpoint)
                .headers(headers -> headers.setBasicAuth(request.clientId(), client.getClientSecret()))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData(formData))
                .retrieve()
                .bodyToMono(Map.class)
                .block();

        if (tokenResponse == null) {
            throw new IllegalStateException("Empty response from token endpoint");
        }

        String accessToken = (String) tokenResponse.get("access_token");
        String refreshToken = (String) tokenResponse.get("refresh_token");

        // Set access token as HttpOnly Secure cookie
        if (accessToken != null) {
            setAccessTokenCookie(response, accessToken);
        }

        // Set refresh token as HttpOnly Secure cookie
        if (refreshToken != null) {
            setRefreshTokenCookie(response, refreshToken);
        }

        // Parse JWT claims from access token
        return buildTokenResponse(accessToken);
    }

    public TokenResponse refreshToken(String refreshTokenCookie, String clientId, String deviceId,
                                       HttpServletResponse response) {
        log.info("Refreshing token for clientId: {}, deviceId: {}", clientId, deviceId);

        OAuthClient client = oAuthClientRepository.findByClientId(clientId)
                .orElseThrow(() -> new ClientNotFoundException(clientId));

        MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
        formData.add("grant_type", "refresh_token");
        formData.add("refresh_token", refreshTokenCookie);

        String tokenEndpoint = environment.getProperty("authservice.token-endpoint", "http://localhost:9000/oauth2/token");

        Map<String, Object> tokenResponse = null;
        try {
            Map<String, Object> res = webClient.post()
                    .uri(tokenEndpoint)
                    .headers(headers -> {
                        headers.setBasicAuth(clientId, client.getClientSecret());
                        if (deviceId != null) {
                            headers.set("X-Device-Id", deviceId);
                        }
                    })
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(BodyInserters.fromFormData(formData))
                    .retrieve()
                    .bodyToMono(Map.class)
                    .block();
            tokenResponse = res;
        } catch (org.springframework.web.reactive.function.client.WebClientResponseException ex) {
            log.error("OAuth2 loopback request failed. Status: {}, Body: {}", ex.getStatusCode(), ex.getResponseBodyAsString());
            throw ex;
        }

        if (tokenResponse == null) {
            throw new IllegalStateException("Empty response from token endpoint");
        }

        String accessToken = (String) tokenResponse.get("access_token");
        String newRefreshToken = (String) tokenResponse.get("refresh_token");

        // Set access token cookie
        if (accessToken != null) {
            setAccessTokenCookie(response, accessToken);
        }

        // Update refresh token cookie
        if (newRefreshToken != null) {
            setRefreshTokenCookie(response, newRefreshToken);
        }

        return buildTokenResponse(accessToken);
    }

    private TokenResponse buildTokenResponse(String accessToken) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessToken);
            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

            @SuppressWarnings("unchecked")
            List<String> roles = claims.getStringListClaim("roles");
            if (roles == null) {
                roles = Collections.emptyList();
            }

            String userType = claims.getStringClaim("user_type");
            Boolean forcePasswordChange = (Boolean) claims.getClaim("force_password_change");
            if (forcePasswordChange == null) {
                forcePasswordChange = false;
            }

            // Return null for accessToken in response body
            return new TokenResponse(null, roles, userType, forcePasswordChange);
        } catch (ParseException ex) {
            log.error("Failed to parse JWT access token: {}", ex.getMessage(), ex);
            throw new IllegalStateException("Failed to parse access token", ex);
        }
    }

    private void setAccessTokenCookie(HttpServletResponse response, String accessToken) {
        Cookie cookie = new Cookie("access_token", accessToken);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setPath("/");
        cookie.setMaxAge(3600); // 1 hour
        response.addCookie(cookie);
    }

    private void setRefreshTokenCookie(HttpServletResponse response, String refreshToken) {
        Cookie cookie = new Cookie("refresh_token", refreshToken);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setPath("/auth/refresh");
        cookie.setMaxAge(7 * 24 * 60 * 60); // 7 days
        response.addCookie(cookie);
    }
}
