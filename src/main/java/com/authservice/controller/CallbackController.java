package com.authservice.controller;

import com.authservice.dto.request.CallbackRequest;
import com.authservice.dto.response.TokenResponse;
import com.authservice.service.TokenService;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class CallbackController {

    private final TokenService tokenService;

    @PostMapping("/callback")
    public ResponseEntity<TokenResponse> handleCallback(
            @Valid @RequestBody CallbackRequest request,
            HttpServletResponse response) {
        TokenResponse tokenResponse = tokenService.handleCallback(request, response);
        return ResponseEntity.ok(tokenResponse);
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refreshToken(
            @CookieValue(name = "refresh_token") String refreshTokenCookie,
            @RequestParam String clientId,
            @RequestHeader(name = "X-Device-Id", required = false) String deviceIdHeader,
            @RequestParam(name = "device_id", required = false) String deviceIdParam,
            HttpServletResponse response) {
        String deviceId = deviceIdHeader != null ? deviceIdHeader : deviceIdParam;
        TokenResponse tokenResponse = tokenService.refreshToken(refreshTokenCookie, clientId, deviceId, response);
        return ResponseEntity.ok(tokenResponse);
    }
}
