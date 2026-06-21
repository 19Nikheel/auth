package com.authservice.dto.request;

import com.authservice.domain.enums.RoleSource;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;

public record CreateClientRequest(
        @NotBlank(message = "Client name is required")
        String name,

        String description,

        @NotEmpty(message = "At least one redirect URI is required")
        List<String> redirectUris,

        @NotEmpty(message = "At least one scope is required")
        List<String> scopes,

        @NotEmpty(message = "At least one grant type is required")
        List<String> grantTypes,

        boolean deviceVerification,

        boolean refreshTokenRotation,

        boolean reuseExpiryOnRotation,

        @Min(value = 60, message = "Token expiry must be at least 60 seconds")
        int tokenExpirySeconds,

        @Min(value = 60, message = "Refresh token expiry must be at least 60 seconds")
        int refreshTokenExpirySeconds,

        boolean enableBaseRole,

        boolean presignedUrlEnabled,

        @NotNull(message = "Role source is required")
        RoleSource roleSource,

        String externalRoleApiUrl,

        String externalRoleApiKey,

        @Size(max = 15, message = "A client can have at most 15 defined roles")
        List<String> definedRoles
) {}
