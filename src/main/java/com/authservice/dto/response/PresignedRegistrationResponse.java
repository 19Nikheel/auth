package com.authservice.dto.response;

public record PresignedRegistrationResponse(
        String message,
        String loginUrl
) {}
