package com.authservice.controller;

import com.authservice.dto.request.LoginRequest;
import com.authservice.dto.response.LoginResponse;
import com.authservice.service.LoginResult;
import com.authservice.service.LoginService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
@RequiredArgsConstructor
public class LoginController {

    private final LoginService loginService;

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @GetMapping("/dashboard")
    public String dashboard() {
        return "dashboard";
    }

    @PostMapping("/auth/login")
    @ResponseBody
    public ResponseEntity<LoginResponse> loginApi(
            @Valid @RequestBody LoginRequest request,
            HttpServletResponse response) {
        
        LoginResult result = loginService.authenticate(request);

        // Set access_token in HttpOnly cookie
        Cookie accessCookie = new Cookie("access_token", result.accessToken());
        accessCookie.setHttpOnly(true);
        accessCookie.setSecure(true);
        accessCookie.setPath("/");
        accessCookie.setMaxAge(3600); // 1 hour
        response.addCookie(accessCookie);

        // Set refresh_token in HttpOnly cookie
        Cookie refreshCookie = new Cookie("refresh_token", result.refreshToken());
        refreshCookie.setHttpOnly(true);
        refreshCookie.setSecure(true);
        refreshCookie.setPath("/auth/refresh");
        refreshCookie.setMaxAge(86400); // 24 hours
        response.addCookie(refreshCookie);

        return ResponseEntity.ok(result.responseDto());
    }
}
