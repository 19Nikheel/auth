package com.authservice.dto.response;

import java.util.UUID;

public record RegistrationResponse(
        UUID userId,
        String username,
        String message
) {}
