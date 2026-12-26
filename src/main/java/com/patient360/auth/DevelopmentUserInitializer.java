package com.patient360.auth;

import com.patient360.user.User;
import com.patient360.user.UserRepository;
import com.patient360.user.UserRole;
import com.patient360.user.UserStatus;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Locale;

@Component
@Profile("development")
public class DevelopmentUserInitializer implements CommandLineRunner {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final String email;
    private final String password;
    private final String fullName;
    private final String role;

    public DevelopmentUserInitializer(UserRepository userRepository, PasswordEncoder passwordEncoder,
                                      @Value("${DEV_USER_EMAIL:}") String email,
                                      @Value("${DEV_USER_PASSWORD:}") String password,
                                      @Value("${DEV_USER_FULL_NAME:}") String fullName,
                                      @Value("${DEV_USER_ROLE:PATIENT}") String role) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.email = email;
        this.password = password;
        this.fullName = fullName;
        this.role = role;
    }

    @Override
    public void run(String... args) {
        if (email.isBlank() || password.isBlank() || fullName.isBlank()) return;
        if (userRepository.existsByEmailIgnoreCase(email)) return;
        UserRole userRole = UserRole.valueOf(role.trim().toUpperCase(Locale.ROOT));
        userRepository.save(new User(fullName.trim(), email, passwordEncoder.encode(password), userRole, UserStatus.ACTIVE));
    }
}
