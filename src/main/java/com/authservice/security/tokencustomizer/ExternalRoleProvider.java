package com.authservice.security.tokencustomizer;

import com.authservice.domain.entity.OAuthClient;
import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.Collections;
import java.util.List;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class ExternalRoleProvider implements RoleProvider {

    private final WebClient webClient;

    @Override
    @CircuitBreaker(name = "externalRoleProvider", fallbackMethod = "fallbackRoles")
    public List<String> getRoles(String username, UUID userId, OAuthClient client) {
        String url = client.getExternalRoleApiUrl() + "?userId=" + username;
        String apiKey = client.getExternalRoleApiKey();

        log.debug("Fetching roles from external API for user '{}', client '{}': {}",
                username, client.getClientId(), url);

        ExternalRoleResponse responseBody = webClient.get()
                .uri(url)
                .header("X-Api-Key", apiKey)
                .retrieve()
                .bodyToMono(ExternalRoleResponse.class)
                .block();

        if (responseBody != null && responseBody.roles() != null) {
            return responseBody.roles();
        }

        return Collections.emptyList();
    }

    @SuppressWarnings("unused")
    private List<String> fallbackRoles(String username, UUID userId, OAuthClient client, Throwable throwable) {
        log.warn("External role API fallback triggered for user '{}', client '{}': {}",
                username, client.getClientId(), throwable.getMessage());
        return Collections.emptyList();
    }

    private record ExternalRoleResponse(List<String> roles) {}
}
