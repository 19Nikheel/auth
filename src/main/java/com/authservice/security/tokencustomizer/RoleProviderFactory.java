package com.authservice.security.tokencustomizer;

import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.enums.RoleSource;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class RoleProviderFactory {

    private final LocalRoleProvider localRoleProvider;
    private final ExternalRoleProvider externalRoleProvider;

    public RoleProvider getProvider(OAuthClient client) {
        if (client.getRoleSource() == RoleSource.OWN_DB) {
            return externalRoleProvider;
        }
        return localRoleProvider;
    }
}
