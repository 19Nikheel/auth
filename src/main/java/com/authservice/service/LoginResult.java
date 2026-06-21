package com.authservice.service;

import com.authservice.dto.response.LoginResponse;

public record LoginResult(
        String accessToken,
        String refreshToken,
        LoginResponse responseDto
) {}
