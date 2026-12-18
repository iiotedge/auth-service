package com.iotmining.services.auth.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.Data;
import lombok.ToString;

/** Body of /refresh and /logout in mobile mode. */
@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class MobileSessionRequest {
    @ToString.Exclude
    private String refreshToken;
}
