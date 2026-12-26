package com.patient360.auth;

import com.patient360.user.UserRole;

public record JwtClaims(long userId, String email, UserRole role, long expiresAtEpochSecond) {
}
