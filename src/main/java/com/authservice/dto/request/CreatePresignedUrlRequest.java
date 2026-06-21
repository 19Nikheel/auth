package com.authservice.dto.request;

import jakarta.validation.constraints.NotBlank;

public record CreatePresignedUrlRequest(
        @NotBlank(message = "Role is required")
        String role
) {}
