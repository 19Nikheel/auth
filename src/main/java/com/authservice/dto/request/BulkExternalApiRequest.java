package com.authservice.dto.request;

import jakarta.validation.constraints.NotBlank;

public record BulkExternalApiRequest(
        @NotBlank(message = "External API URL is required")
        String externalApiUrl,

        @NotBlank(message = "External API key is required")
        String externalApiKey,

        @NotBlank(message = "Default role is required")
        String defaultRole
) {}
