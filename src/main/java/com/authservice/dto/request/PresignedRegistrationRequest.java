package com.authservice.dto.request;

import jakarta.validation.constraints.NotBlank;

public record PresignedRegistrationRequest(
        @NotBlank(message = "Token is required")
        String token,

        @NotBlank(message = "Username is required")
        String username,

        @NotBlank(message = "Password is required")
        String password
) {}
