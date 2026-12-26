package com.patient360.auth.dto;

public record LoginData(String accessToken, String tokenType, long expiresIn, UserProfileResponse user) {
}
