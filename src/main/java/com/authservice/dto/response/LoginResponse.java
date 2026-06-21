package com.authservice.dto.response;

import java.util.List;

public record LoginResponse(
        List<String> roles,
        String userType,
        boolean forcePasswordChange,
        String message
) {}
