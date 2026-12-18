package com.iotmining.services.auth.util;

import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.security.UserPrincipal;
import com.iotmining.services.auth.support.TestDataFactory;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("JwtTokenProvider: claims a caller may add to an access token")
class JwtTokenProviderTest {

    private static final String SECRET_VALUE = "value-that-must-not-appear";

    private final User user = TestDataFactory.user("john.doe", "ROLE_USER");

    @BeforeEach
    void setUp() {
        TestDataFactory.initJwtProvider();
    }

    @Test
    @DisplayName("allows exactly client and did")
    void allowList() {
        assertThat(JwtTokenProvider.SESSION_CLAIMS).containsExactlyInAnyOrder("client", "did");
    }

    @Test
    @DisplayName("adds client and did, next to the standard claims")
    void sessionClaims() {
        String deviceId = UUID.randomUUID().toString();

        Claims claims = JwtTokenProvider.extractAllClaims(
                JwtTokenProvider.generateAccessToken(user, Map.of("client", "mobile", "did", deviceId)));

        assertThat(claims)
                .containsEntry("client", "mobile")
                .containsEntry("did", deviceId)
                .containsEntry("sub", "john.doe")
                .containsKeys("exp", "iat")
                .doesNotContainKey("scope");
    }

    @Test
    @DisplayName("works without session claims")
    void none() {
        Claims claims = JwtTokenProvider.extractAllClaims(JwtTokenProvider.generateAccessToken(user, Map.of()));

        assertThat(claims).doesNotContainKeys("client", "did", "scope").containsKeys("exp", "iat");
    }

    @ParameterizedTest
    @ValueSource(strings = {"scope", "aud", "sub", "iss", "jti", "nbf", "exp", "iat", "userId", "role",
            "username", "tenantId", "tenantType", "accessLevel", "superAdmin", "Client", "DID", "device", ""})
    @DisplayName("refuses any other claim, for both entry points, naming it but not its value")
    void refusesOtherClaims(String name) {
        Map<String, String> claims = Map.of("client", "mobile", name, SECRET_VALUE);

        assertThatThrownBy(() -> JwtTokenProvider.generateAccessToken(user, claims))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("[" + name + "]")
                .hasMessageNotContaining(SECRET_VALUE);
        assertThatThrownBy(() -> JwtTokenProvider.generateToken(new UserPrincipal(user), List.of("ROLE_USER"), claims))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("[" + name + "]");
    }
}
