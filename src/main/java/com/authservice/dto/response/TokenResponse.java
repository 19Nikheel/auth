package com.authservice.dto.response;

import java.util.List;

public record TokenResponse(
        String accessToken,
        List<String> roles,
        String userType,
        boolean forcePasswordChange
) {}
