package com.patient360.auth;

public class AuthenticationFailureException extends RuntimeException {
    public AuthenticationFailureException() {
        super("Invalid email or password");
    }
}
