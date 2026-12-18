package com.iotmining.services.auth.services;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;

/**
 * Outcome of a login or an MFA verification.
 *
 * @param response            what the client gets, including "statusCode"
 * @param userId              the user, or null unless the login is complete
 * @param passwordFingerprint {@link #fingerprint} of the stored password hash
 *                            the given password matched, for checking later
 *                            that it is still the current one; never part of
 *                            the response
 */
public record LoginResult(Map<String, Object> response, UUID userId, String passwordFingerprint) {

    static LoginResult incomplete(Map<String, Object> response) {
        return new LoginResult(response, null, null);
    }

    public boolean complete() {
        return userId != null;
    }

    /** Tells whether two password hashes are the same without revealing either. */
    public static String fingerprint(String passwordHash) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(passwordHash.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return "LoginResult[statusCode=" + response.get("statusCode") + ", userId=" + userId + "]";
    }
}
