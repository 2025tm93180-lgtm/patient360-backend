package com.patient360.auth;

import com.patient360.user.User;
import com.patient360.user.UserRole;

public record UserPrincipal(Long id, String fullName, String email, UserRole role) {
    public static UserPrincipal from(User user) {
        return new UserPrincipal(user.getId(), user.getFullName(), user.getEmail(), user.getRole());
    }
}
