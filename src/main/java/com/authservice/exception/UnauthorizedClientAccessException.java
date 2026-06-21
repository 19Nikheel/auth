package com.authservice.exception;

public class UnauthorizedClientAccessException extends RuntimeException {
    public UnauthorizedClientAccessException(String message) {
        super(message);
    }
}
