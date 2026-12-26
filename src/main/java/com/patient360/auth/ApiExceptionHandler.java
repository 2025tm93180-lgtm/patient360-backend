package com.patient360.auth;

import tools.jackson.databind.json.JsonMapper;
import com.patient360.auth.dto.ApiResponse;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.io.IOException;

@RestControllerAdvice
public class ApiExceptionHandler {
    private final JsonMapper objectMapper;

    public ApiExceptionHandler(JsonMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @ExceptionHandler(AuthenticationFailureException.class)
    public void handleAuthenticationFailure(HttpServletResponse response) throws IOException {
        SecurityConfiguration.writeFailure(response, objectMapper, HttpStatus.UNAUTHORIZED, "Invalid email or password");
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
    public void handleInvalidRequest(HttpServletResponse response) throws IOException {
        SecurityConfiguration.writeFailure(response, objectMapper, HttpStatus.BAD_REQUEST, "Invalid request");
    }
}
