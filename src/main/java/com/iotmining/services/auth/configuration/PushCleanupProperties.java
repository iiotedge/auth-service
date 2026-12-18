package com.iotmining.services.auth.configuration;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.PositiveOrZero;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Removal of push registrations when mobile sessions end (see
 * PushRegistrationCleanup). The address of notification-service is
 * {@code notification.service.url}.
 *
 * @param enabled     whether push registrations are removed at all
 * @param maxAttempts how often one removal is tried before it is given up
 * @param backoffMs   pause before the second attempt; each further pause is four times as long
 */
@Validated
@ConfigurationProperties("app.push-cleanup")
public record PushCleanupProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue("3") @Min(1) @Max(10) int maxAttempts,
        @DefaultValue("2000") @PositiveOrZero long backoffMs) {
}
