package com.patient360.auth;

import com.patient360.auth.dto.LoginRequest;
import com.patient360.user.User;
import com.patient360.user.UserRepository;
import com.patient360.user.UserRole;
import com.patient360.user.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {
    @Mock UserRepository userRepository;
    @Mock JwtService jwtService;

    private BCryptPasswordEncoder passwordEncoder;
    private AuthService authService;
    private User activeUser;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder();
        authService = new AuthService(userRepository, passwordEncoder, jwtService);
        activeUser = new User("Dr. Example", "doctor@example.com", passwordEncoder.encode("example-password"),
                UserRole.DOCTOR, UserStatus.ACTIVE);
    }

    @Test
    void successfulLoginReturnsTokenAndProfile() {
        when(userRepository.findByEmailIgnoreCase("doctor@example.com")).thenReturn(Optional.of(activeUser));
        when(jwtService.generateToken(activeUser)).thenReturn("signed-token");
        when(jwtService.getExpirationSeconds()).thenReturn(3600L);

        var result = authService.login(new LoginRequest("doctor@example.com", "example-password"));

        assertEquals("signed-token", result.accessToken());
        assertEquals("Bearer", result.tokenType());
        assertEquals("DOCTOR", result.user().role());
    }

    @Test
    void incorrectPasswordUsesGenericAuthenticationFailure() {
        when(userRepository.findByEmailIgnoreCase("doctor@example.com")).thenReturn(Optional.of(activeUser));
        assertThrows(AuthenticationFailureException.class,
                () -> authService.login(new LoginRequest("doctor@example.com", "wrong-password")));
    }

    @Test
    void unknownEmailUsesGenericAuthenticationFailure() {
        when(userRepository.findByEmailIgnoreCase("missing@example.com")).thenReturn(Optional.empty());
        assertThrows(AuthenticationFailureException.class,
                () -> authService.login(new LoginRequest("missing@example.com", "example-password")));
    }

    @Test
    void inactiveAccountCannotLogin() {
        User inactive = new User("Dr. Example", "doctor@example.com", passwordEncoder.encode("example-password"),
                UserRole.DOCTOR, UserStatus.INACTIVE);
        when(userRepository.findByEmailIgnoreCase("doctor@example.com")).thenReturn(Optional.of(inactive));
        assertThrows(AuthenticationFailureException.class,
                () -> authService.login(new LoginRequest("doctor@example.com", "example-password")));
    }

    @Test
    void blockedAccountCannotLogin() {
        User blocked = new User("Dr. Example", "doctor@example.com", passwordEncoder.encode("example-password"),
                UserRole.DOCTOR, UserStatus.BLOCKED);
        when(userRepository.findByEmailIgnoreCase("doctor@example.com")).thenReturn(Optional.of(blocked));
        assertThrows(AuthenticationFailureException.class,
                () -> authService.login(new LoginRequest("doctor@example.com", "example-password")));
    }

    @Test
    void passwordEncoderStoresOnlyBcryptHash() {
        String hash = passwordEncoder.encode("example-password");
        org.junit.jupiter.api.Assertions.assertNotEquals("example-password", hash);
        org.junit.jupiter.api.Assertions.assertTrue(passwordEncoder.matches("example-password", hash));
    }
}
