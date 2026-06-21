package com.authservice.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record MauRegistrationRequest(
        @NotBlank(message = "Username is required")
        String username,

        @NotBlank(message = "Password is required")
        @Size(min = 8, message = "Password must be at least 8 characters")
        String password,

        @NotBlank(message = "Phone is required")
        @Pattern(regexp = "^\\+[1-9]\\d{6,14}$", message = "Phone must be in international format (e.g. +1234567890)")
        String phone,

        @NotBlank(message = "Alt phone is required")
        @Pattern(regexp = "^\\+[1-9]\\d{6,14}$", message = "Alt phone must be in international format (e.g. +1234567890)")
        String altPhone
) {}
