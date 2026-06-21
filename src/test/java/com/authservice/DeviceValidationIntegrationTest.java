package com.authservice;

import com.authservice.domain.entity.User;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.enums.UserType;
import com.authservice.domain.enums.RoleSource;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.domain.repository.RefreshTokenRepository;
import com.authservice.domain.repository.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import jakarta.servlet.http.Cookie;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "authservice.token-endpoint=http://localhost:${local.server.port}/oauth2/token"
})
@AutoConfigureMockMvc
public class DeviceValidationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private OAuthClientRepository oAuthClientRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private RegisteredClientRepository registeredClientRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    private final ObjectMapper objectMapper = new ObjectMapper();

    private String testUsername;

    @BeforeEach
    void setup() {
        // Clean up any existing registered client to avoid stale DB state from previous runs
        jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE client_id = ?", "main-app");

        // Create user
        testUsername = "testuser_" + UUID.randomUUID().toString().substring(0, 8);
        User testUser = User.builder()
                .username(testUsername)
                .password(passwordEncoder.encode("password123"))
                .type(UserType.TYPE_MAU)
                .enabled(true)
                .build();
        testUser = userRepository.save(testUser);

        // Save OAuthClient
        oAuthClientRepository.findByClientId("main-app").ifPresent(oAuthClientRepository::delete);
        OAuthClient client = OAuthClient.builder()
                .clientId("main-app")
                .clientSecret("secret")
                .name("Main Application")
                .redirectUris(List.of("http://localhost:3000/callback"))
                .scopes(List.of("read", "MAU", "OAUTH_USER"))
                .grantTypes(List.of("authorization_code", "refresh_token"))
                .roleSource(RoleSource.AUTH_DB)
                .createdByMauId(testUser.getId())
                .build();
        oAuthClientRepository.save(client);

        // Save RegisteredClient in authorization server
        RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("main-app")
                .clientSecret(passwordEncoder.encode("secret"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:3000/callback")
                .scope("read")
                .scope("MAU")
                .scope("OAUTH_USER")
                .build();
        registeredClientRepository.save(registeredClient);
    }

    @Test
    void testCredentialsLoginAndRefreshFlowWithDeviceValidation() throws Exception {
        // 1. Perform credential login
        Map<String, String> loginRequest = new HashMap<>();
        loginRequest.put("username", testUsername);
        loginRequest.put("password", "password123");
        loginRequest.put("deviceId", "my-test-device");
        loginRequest.put("clientId", "main-app");

        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk())
                .andReturn();

        Cookie accessCookie = loginResult.getResponse().getCookie("access_token");
        Cookie refreshCookie = loginResult.getResponse().getCookie("refresh_token");

        assertThat(accessCookie).isNotNull();
        assertThat(refreshCookie).isNotNull();
        assertThat(accessCookie.isHttpOnly()).isTrue();
        assertThat(refreshCookie.isHttpOnly()).isTrue();

        // 2. Refresh token with correct device id
        mockMvc.perform(post("/auth/refresh")
                        .param("clientId", "main-app")
                        .header("X-Device-Id", "my-test-device")
                        .cookie(refreshCookie))
                .andExpect(status().isOk());

        // 3. Refresh token with mismatching device id
        mockMvc.perform(post("/auth/refresh")
                        .param("clientId", "main-app")
                        .header("X-Device-Id", "wrong-device")
                        .cookie(refreshCookie))
                .andExpect(status().isUnauthorized());

        // 4. Refresh token with missing device id
        mockMvc.perform(post("/auth/refresh")
                        .param("clientId", "main-app")
                        .cookie(refreshCookie))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testClientConfigurableTokenRotationAndAbsoluteExpiry() throws Exception {
        // Clean up registered client table
        jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE client_id = ?", "client-absolute-rotation");
        jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE client_id = ?", "client-fixed-lifespan");

        // Create user
        String username = "testuser_" + UUID.randomUUID().toString().substring(0, 8);
        User user = User.builder()
                .username(username)
                .password(passwordEncoder.encode("password123"))
                .type(UserType.TYPE_MAU)
                .enabled(true)
                .build();
        user = userRepository.save(user);

        // 1. Test Scenario A: Absolute Rotation (refreshTokenRotation = true, reuseExpiryOnRotation = true)
        String clientAId = "client-absolute-rotation";
        oAuthClientRepository.findByClientId(clientAId).ifPresent(oAuthClientRepository::delete);
        OAuthClient clientA = OAuthClient.builder()
                .clientId(clientAId)
                .clientSecret("secret")
                .name("Absolute Rotation App")
                .redirectUris(List.of("http://localhost:3000/callback"))
                .scopes(List.of("read", "OAUTH_USER"))
                .grantTypes(List.of("authorization_code", "refresh_token"))
                .refreshTokenRotation(true)
                .reuseExpiryOnRotation(true)
                .tokenExpirySeconds(3600)
                .refreshTokenExpirySeconds(86400)
                .roleSource(RoleSource.AUTH_DB)
                .createdByMauId(user.getId())
                .build();
        oAuthClientRepository.save(clientA);

        RegisteredClient regClientA = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientAId)
                .clientSecret(passwordEncoder.encode("secret"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:3000/callback")
                .scope("read")
                .scope("OAUTH_USER")
                .tokenSettings(org.springframework.security.oauth2.server.authorization.settings.TokenSettings.builder()
                        .accessTokenTimeToLive(java.time.Duration.ofSeconds(3600))
                        .refreshTokenTimeToLive(java.time.Duration.ofSeconds(86400))
                        .reuseRefreshTokens(false) // Rotation is true
                        .build())
                .build();
        registeredClientRepository.save(regClientA);

        // Login as user for client A
        Map<String, String> loginRequestA = new HashMap<>();
        loginRequestA.put("username", username);
        loginRequestA.put("password", "password123");
        loginRequestA.put("deviceId", "device-a");
        loginRequestA.put("clientId", clientAId);

        MvcResult loginResultA = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequestA)))
                .andExpect(status().isOk())
                .andReturn();

        Cookie refreshCookieA1 = loginResultA.getResponse().getCookie("refresh_token");
        assertThat(refreshCookieA1).isNotNull();

        // Check expiration in DB first
        com.authservice.domain.entity.RefreshToken rtA1 = refreshTokenRepository.findByCurrentJti(refreshCookieA1.getValue()).orElseThrow();
        java.time.Instant originalExpiryA = rtA1.getExpiresAt();

        // Refresh token
        MvcResult refreshResultA = mockMvc.perform(post("/auth/refresh")
                        .param("clientId", clientAId)
                        .header("X-Device-Id", "device-a")
                        .cookie(refreshCookieA1))
                .andExpect(status().isOk())
                .andReturn();

        Cookie refreshCookieA2 = refreshResultA.getResponse().getCookie("refresh_token");
        assertThat(refreshCookieA2).isNotNull();
        // Since rotation is ON, JTI must be different
        assertThat(refreshCookieA2.getValue()).isNotEqualTo(refreshCookieA1.getValue());

        // The rotated token's expiresAt must be exactly equal to the originalExpiryA (reuseExpiryOnRotation = true)
        com.authservice.domain.entity.RefreshToken rtA2 = refreshTokenRepository.findByCurrentJti(refreshCookieA2.getValue()).orElseThrow();
        assertThat(rtA2.getExpiresAt()).isEqualTo(originalExpiryA);


        // 2. Test Scenario B: Fixed Lifespan / No Rotation (refreshTokenRotation = false, reuseExpiryOnRotation = true)
        String clientBId = "client-fixed-lifespan";
        oAuthClientRepository.findByClientId(clientBId).ifPresent(oAuthClientRepository::delete);
        OAuthClient clientB = OAuthClient.builder()
                .clientId(clientBId)
                .clientSecret("secret")
                .name("Fixed Lifespan App")
                .redirectUris(List.of("http://localhost:3000/callback"))
                .scopes(List.of("read", "OAUTH_USER"))
                .grantTypes(List.of("authorization_code", "refresh_token"))
                .refreshTokenRotation(false) // Rotation is false
                .reuseExpiryOnRotation(true)
                .tokenExpirySeconds(3600)
                .refreshTokenExpirySeconds(86400)
                .roleSource(RoleSource.AUTH_DB)
                .createdByMauId(user.getId())
                .build();
        oAuthClientRepository.save(clientB);

        RegisteredClient regClientB = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientBId)
                .clientSecret(passwordEncoder.encode("secret"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:3000/callback")
                .scope("read")
                .scope("OAUTH_USER")
                .tokenSettings(org.springframework.security.oauth2.server.authorization.settings.TokenSettings.builder()
                        .accessTokenTimeToLive(java.time.Duration.ofSeconds(3600))
                        .refreshTokenTimeToLive(java.time.Duration.ofSeconds(86400))
                        .reuseRefreshTokens(true) // Rotation is false
                        .build())
                .build();
        registeredClientRepository.save(regClientB);

        // Login as user for client B
        Map<String, String> loginRequestB = new HashMap<>();
        loginRequestB.put("username", username);
        loginRequestB.put("password", "password123");
        loginRequestB.put("deviceId", "device-b");
        loginRequestB.put("clientId", clientBId);

        MvcResult loginResultB = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequestB)))
                .andExpect(status().isOk())
                .andReturn();

        Cookie refreshCookieB1 = loginResultB.getResponse().getCookie("refresh_token");
        assertThat(refreshCookieB1).isNotNull();

        // Check expiration in DB first
        com.authservice.domain.entity.RefreshToken rtB1 = refreshTokenRepository.findByCurrentJti(refreshCookieB1.getValue()).orElseThrow();
        java.time.Instant originalExpiryB = rtB1.getExpiresAt();

        // Refresh token
        MvcResult refreshResultB = mockMvc.perform(post("/auth/refresh")
                        .param("clientId", clientBId)
                        .header("X-Device-Id", "device-b")
                        .cookie(refreshCookieB1))
                .andExpect(status().isOk())
                .andReturn();

        Cookie refreshCookieB2 = refreshResultB.getResponse().getCookie("refresh_token");
        assertThat(refreshCookieB2).isNotNull();
        // Since rotation is OFF, JTI must be exactly the same
        assertThat(refreshCookieB2.getValue()).isEqualTo(refreshCookieB1.getValue());

        com.authservice.domain.entity.RefreshToken rtB2 = refreshTokenRepository.findByCurrentJti(refreshCookieB2.getValue()).orElseThrow();
        // The expiration date must remain the same originalExpiryB
        assertThat(rtB2.getExpiresAt()).isEqualTo(originalExpiryB);
    }
}
