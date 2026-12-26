package com.patient360.auth;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import com.patient360.user.User;
import com.patient360.user.UserRole;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

@Service
public class JwtService {
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String SECRET_CONFIGURATION_ERROR = "JWT_SECRET is required and must be Base64-encoded "
            + "to at least 32 bytes; generate a value with: openssl rand -base64 32";
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final JsonMapper objectMapper;
    private final byte[] signingKey;
    private final long expirationSeconds;
    private final Clock clock;

    public JwtService(JsonMapper objectMapper,
                      @Value("${app.jwt.secret:}") String encodedSecret,
                      @Value("${app.jwt.expiration-seconds:3600}") long expirationSeconds,
                      Clock clock) {
        this.objectMapper = objectMapper;
        try {
            this.signingKey = Base64.getDecoder().decode(encodedSecret);
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException(SECRET_CONFIGURATION_ERROR);
        }
        if (signingKey.length < 32) {
            throw new IllegalStateException(SECRET_CONFIGURATION_ERROR);
        }
        if (expirationSeconds <= 0) {
            throw new IllegalStateException("JWT_EXPIRATION_SECONDS must be positive");
        }
        this.expirationSeconds = expirationSeconds;
        this.clock = clock;
    }

    public String generateToken(User user) {
        long issuedAt = clock.instant().getEpochSecond();
        Map<String, Object> header = Map.of("alg", "HS256", "typ", "JWT");
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", user.getEmail());
        claims.put("uid", user.getId());
        claims.put("role", user.getRole().name());
        claims.put("iat", issuedAt);
        claims.put("exp", issuedAt + expirationSeconds);
        try {
            String unsigned = encodeJson(header) + "." + encodeJson(claims);
            return unsigned + "." + ENCODER.encodeToString(sign(unsigned));
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to create access token", exception);
        }
    }

    public JwtClaims validateToken(String token) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3) throw new JwtException();

            String unsigned = parts[0] + "." + parts[1];
            byte[] suppliedSignature = DECODER.decode(parts[2]);
            if (!MessageDigest.isEqual(sign(unsigned), suppliedSignature)) throw new JwtException();

            JsonNode header = objectMapper.readTree(DECODER.decode(parts[0]));
            JsonNode payload = objectMapper.readTree(DECODER.decode(parts[1]));
            if (!"HS256".equals(header.path("alg").stringValue(""))
                    || !"JWT".equals(header.path("typ").stringValue(""))) {
                throw new JwtException();
            }
            long userId = payload.path("uid").asLong();
            long expiresAt = payload.path("exp").asLong();
            String email = payload.path("sub").stringValue("");
            UserRole role = UserRole.valueOf(payload.path("role").stringValue(""));
            if (userId <= 0 || email.isBlank() || expiresAt <= clock.instant().getEpochSecond()) {
                throw new JwtException();
            }
            return new JwtClaims(userId, email, role, expiresAt);
        } catch (JwtException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new JwtException();
        }
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }

    private String encodeJson(Object value) throws Exception {
        return ENCODER.encodeToString(objectMapper.writeValueAsBytes(value));
    }

    private byte[] sign(String content) throws Exception {
        Mac mac = Mac.getInstance(HMAC_ALGORITHM);
        mac.init(new SecretKeySpec(signingKey, HMAC_ALGORITHM));
        return mac.doFinal(content.getBytes(StandardCharsets.US_ASCII));
    }

    public static final class JwtException extends RuntimeException {
        public JwtException() { super("Invalid access token"); }
    }
}
