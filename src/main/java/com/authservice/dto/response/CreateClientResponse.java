package com.authservice.dto.response;

public record CreateClientResponse(
        String clientId,
        String clientSecret,
        String name,
        boolean refreshTokenRotation,
        boolean reuseExpiryOnRotation,
        String message
) {}
