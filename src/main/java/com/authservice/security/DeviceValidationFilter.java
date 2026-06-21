package com.authservice.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

@Slf4j
@Component
@RequiredArgsConstructor
public class DeviceValidationFilter extends OncePerRequestFilter {

    private final JwtDecoder jwtDecoder;

    private static final String DEVICE_ID_HEADER = "X-Device-Id";

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String token = null;
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            token = authHeader.substring(7);
        } else if (request.getCookies() != null) {
            for (jakarta.servlet.http.Cookie cookie : request.getCookies()) {
                if ("access_token".equals(cookie.getName())) {
                    token = cookie.getValue();
                    break;
                }
            }
        }

        if (token != null) {
            try {
                Jwt jwt = jwtDecoder.decode(token);
                String tokenDeviceId = jwt.getClaim("device_id");

                if (tokenDeviceId != null) {
                    String requestDeviceId = request.getHeader(DEVICE_ID_HEADER);
                    if (requestDeviceId == null) {
                        requestDeviceId = request.getParameter("device_id");
                    }
                    if (requestDeviceId == null || !requestDeviceId.equals(tokenDeviceId)) {
                        log.warn("Device validation failed. Token device_id: '{}', Request device_id: '{}'",
                                tokenDeviceId, requestDeviceId);
                        writeErrorResponse(response, "Device ID validation failed. The device used to access this resource does not match the token registration.");
                        return;
                    }
                }
            } catch (Exception e) {
                log.debug("Failed to decode token for device validation check: {}", e.getMessage());
            }
        }

        filterChain.doFilter(request, response);
    }

    private void writeErrorResponse(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());

        String errorBody = String.format("""
                {
                    "error": "unauthorized_device",
                    "error_description": "%s"
                }
                """, message);

        response.getWriter().write(errorBody);
        response.getWriter().flush();
    }
}
