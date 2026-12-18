package com.iotmining.services.auth.configuration;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * @param refreshTtlMs           how long a session lasts without a refresh
 * @param refreshGraceMs         how long parallel requests with one token each get a token of their own
 * @param maxDevices             how many devices of one user can be signed in
 * @param refreshLimitPerSession refreshes per minute and session
 * @param unknownTokenLimitPerIp refreshes with an unknown token per minute and client address
 */
@Validated
@ConfigurationProperties("app.mobile-session")
public record MobileSessionProperties(
        @DefaultValue("2592000000") @Positive long refreshTtlMs,
        @DefaultValue("30000") @PositiveOrZero long refreshGraceMs,
        @DefaultValue("10") @Min(1) int maxDevices,
        @DefaultValue("10") @Min(1) int refreshLimitPerSession,
        @DefaultValue("300") @Min(1) int unknownTokenLimitPerIp) {
}
