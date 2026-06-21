package com.authservice.security;

import com.authservice.domain.enums.UserType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

@Slf4j
@Component
public class ClientOnlyAuthorizationFilter extends OncePerRequestFilter {

    private static final String OAUTH2_AUTHORIZE_ENDPOINT = "/oauth2/authorize";

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        if (!OAUTH2_AUTHORIZE_ENDPOINT.equals(request.getServletPath())) {
            filterChain.doFilter(request, response);
            return;
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            filterChain.doFilter(request, response);
            return;
        }

        Object principal = authentication.getPrincipal();
        if (!(principal instanceof CustomUserDetails userDetails)) {
            filterChain.doFilter(request, response);
            return;
        }

        if (userDetails.getUserType() != UserType.TYPE_CLIENT_ONLY) {
            filterChain.doFilter(request, response);
            return;
        }

        // TYPE_CLIENT_ONLY users can only authorize against their allowed client
        String requestedClientId = request.getParameter("client_id");
        String allowedClientId = userDetails.getAllowedClientId();

        if (allowedClientId == null || !allowedClientId.equals(requestedClientId)) {
            log.warn("Client-only user '{}' attempted to authorize against client '{}' but is restricted to '{}'",
                    userDetails.getUsername(), requestedClientId, allowedClientId);
            writeOAuth2ErrorResponse(response);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private void writeOAuth2ErrorResponse(HttpServletResponse response) throws IOException {
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());

        String errorBody = """
                {
                    "error": "access_denied",
                    "error_description": "This user is not authorized to access the requested client application."
                }
                """;

        response.getWriter().write(errorBody);
        response.getWriter().flush();
    }
}
