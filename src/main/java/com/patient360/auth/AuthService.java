package com.patient360.auth;

import com.patient360.auth.dto.LoginData;
import com.patient360.auth.dto.LoginRequest;
import com.patient360.auth.dto.UserProfileResponse;
import com.patient360.user.User;
import com.patient360.user.UserRepository;
import com.patient360.user.UserStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, JwtService jwtService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    public LoginData login(LoginRequest request) {
        User user = userRepository.findByEmailIgnoreCase(request.email().trim())
                .orElseThrow(AuthenticationFailureException::new);
        if (user.getStatus() != UserStatus.ACTIVE || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new AuthenticationFailureException();
        }
        return new LoginData(jwtService.generateToken(user), "Bearer", jwtService.getExpirationSeconds(),
                UserProfileResponse.from(user));
    }
}
