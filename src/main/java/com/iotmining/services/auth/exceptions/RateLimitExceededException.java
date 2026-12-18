package com.iotmining.services.auth.exceptions;

import java.time.Duration;
import java.util.Optional;

public class RateLimitExceededException extends RuntimeException {

  private final Duration retryAfter;

  public RateLimitExceededException(String message) {
    this(message, null);
  }

  /** @param retryAfter how long until a request is accepted again, or {@code null} if unknown */
  public RateLimitExceededException(String message, Duration retryAfter) {
    super(message);
    this.retryAfter = retryAfter;
  }

  public Optional<Duration> getRetryAfter() {
    return Optional.ofNullable(retryAfter);
  }

  /** The wait in whole seconds for a {@code Retry-After} header: rounded up, at least 1. */
  public Optional<Long> getRetryAfterSeconds() {
    return getRetryAfter().map(wait -> Math.max(1, wait.plusMillis(999).toSeconds()));
  }
}
