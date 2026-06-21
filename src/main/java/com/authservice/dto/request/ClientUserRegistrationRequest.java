package com.authservice.dto.request;

import jakarta.validation.constraints.NotBlank;

public record ClientUserRegistrationRequest(
        @NotBlank(message = "Username is required")
        String username,

        @NotBlank(message = "Password is required")
        String password,

        @NotBlank(message = "Role is required")
        String role
) {}
