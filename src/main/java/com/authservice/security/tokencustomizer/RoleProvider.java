package com.authservice.security.tokencustomizer;

import com.authservice.domain.entity.OAuthClient;

import java.util.List;
import java.util.UUID;

public interface RoleProvider {
    List<String> getRoles(String username, UUID userId, OAuthClient client);
}
