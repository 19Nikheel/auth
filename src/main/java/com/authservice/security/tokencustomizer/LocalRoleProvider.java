package com.authservice.security.tokencustomizer;

import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.repository.UserClientRoleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class LocalRoleProvider implements RoleProvider {

    private final UserClientRoleRepository userClientRoleRepository;

    @Override
    public List<String> getRoles(String username, UUID userId, OAuthClient client) {
        return userClientRoleRepository.findRolesByUserIdAndClientId(userId, client.getClientId());
    }
}
