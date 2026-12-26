package com.patient360.auth.dto;

import com.patient360.user.User;

public record UserProfileResponse(Long id, String fullName, String email, String role) {
    public static UserProfileResponse from(User user) {
        return new UserProfileResponse(user.getId(), user.getFullName(), user.getEmail(), user.getRole().name());
    }
}
