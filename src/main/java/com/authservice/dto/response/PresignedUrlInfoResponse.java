package com.authservice.dto.response;

public record PresignedUrlInfoResponse(
        String clientName,
        String clientId,
        String role,
        boolean hasAccount
) {}
