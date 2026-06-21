package com.authservice.controller;

import com.authservice.dto.request.MauRegistrationRequest;
import com.authservice.dto.request.PresignedRegistrationRequest;
import com.authservice.dto.request.StandardRegistrationRequest;
import com.authservice.dto.response.PresignedRegistrationResponse;
import com.authservice.dto.response.PresignedUrlInfoResponse;
import com.authservice.dto.response.RegistrationResponse;
import com.authservice.service.RegistrationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class RegistrationController {

    private final RegistrationService registrationService;

    @PostMapping("/register/mau")
    public ResponseEntity<RegistrationResponse> registerMau(
            @Valid @RequestBody MauRegistrationRequest request) {
        RegistrationResponse response = registrationService.registerMau(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/register")
    public ResponseEntity<RegistrationResponse> registerStandard(
            @Valid @RequestBody StandardRegistrationRequest request) {
        RegistrationResponse response = registrationService.registerStandard(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @GetMapping("/register/presigned")
    public ResponseEntity<PresignedUrlInfoResponse> getPresignedUrlInfo(
            @RequestParam String token,
            @RequestParam(required = false) String username) {
        PresignedUrlInfoResponse response = registrationService.getPresignedUrlInfo(token, username);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/register/presigned")
    public ResponseEntity<PresignedRegistrationResponse> registerViaPresignedUrl(
            @Valid @RequestBody PresignedRegistrationRequest request) {
        PresignedRegistrationResponse response = registrationService.registerViaPresignedUrl(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }
}
