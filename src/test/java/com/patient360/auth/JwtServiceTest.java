package com.patient360.auth;

import tools.jackson.databind.json.JsonMapper;
import com.patient360.user.User;
import com.patient360.user.UserRole;
import com.patient360.user.UserStatus;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JwtServiceTest {
    private static final String SECRET = Base64.getEncoder().encodeToString(
            "test-signing-key-with-at-least-thirty-two-bytes".getBytes());
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void generatesAndValidatesSignedToken() throws Exception {
        JwtService jwtService = service(3600, NOW);
        String token = jwtService.generateToken(user());

        JwtClaims claims = jwtService.validateToken(token);

        assertEquals(42L, claims.userId());
        assertEquals("doctor@example.com", claims.email());
        assertEquals(UserRole.DOCTOR, claims.role());
        assertEquals(NOW.getEpochSecond() + 3600, claims.expiresAtEpochSecond());
    }

    @Test
    void rejectsExpiredToken() throws Exception {
        String token = service(1, NOW).generateToken(user());
        assertThrows(JwtService.JwtException.class, () -> service(1, NOW.plusSeconds(1)).validateToken(token));
    }

    private JwtService service(long expiry, Instant now) {
        return new JwtService(JsonMapper.builder().build(), SECRET, expiry, Clock.fixed(now, ZoneOffset.UTC));
    }

    private User user() throws Exception {
        User user = new User("Dr. Example", "doctor@example.com", "not-a-real-hash", UserRole.DOCTOR, UserStatus.ACTIVE);
        Field id = User.class.getDeclaredField("id");
        id.setAccessible(true);
        id.set(user, 42L);
        return user;
    }
}
