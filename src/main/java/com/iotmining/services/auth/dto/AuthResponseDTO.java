package com.iotmining.services.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class AuthResponseDTO {
    private String accessToken;
    private Boolean isAccountActive;

    /** Only for mobile sessions; browsers get the refresh token as a cookie. */
    @ToString.Exclude
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String refreshToken;

    /** Epoch milliseconds, set together with {@link #refreshToken}. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Long refreshExpiresAt;

    public AuthResponseDTO(String accessToken, Boolean isAccountActive) {
        this(accessToken, isAccountActive, null, null);
    }
}
