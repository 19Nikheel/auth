package com.authservice.dto.request;

import jakarta.validation.constraints.NotBlank;

public record CallbackRequest(
        @NotBlank(message = "Authorization code is required")
        String code,

        @NotBlank(message = "State is required")
        String state,

        @NotBlank(message = "Redirect URI is required")
        String redirectUri,

        @NotBlank(message = "Client ID is required")
        String clientId,

        String codeVerifier
) {}
