package com.authservice.exception;

public class InvalidPresignedTokenException extends RuntimeException {
    public InvalidPresignedTokenException(String token) {
        super("Invalid or inactive presigned token: " + token);
    }
}
