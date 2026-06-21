package com.authservice.dto.external;

public record ExternalUserRecord(
        String username,
        String password,
        String role
) {}
