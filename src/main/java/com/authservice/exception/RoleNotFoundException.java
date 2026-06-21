package com.authservice.exception;

public class RoleNotFoundException extends RuntimeException {
    public RoleNotFoundException(String role, String clientId) {
        super("Role '" + role + "' not found in client '" + clientId + "' defined roles");
    }
}
