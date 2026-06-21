package com.authservice.dto.response;

public record CreatePresignedUrlResponse(
        String url,
        String role,
        String clientId
) {}
