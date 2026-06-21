package com.authservice.exception;

public class ForcePasswordChangeException extends RuntimeException {
    public ForcePasswordChangeException() {
        super("Password change required before proceeding");
    }
}
