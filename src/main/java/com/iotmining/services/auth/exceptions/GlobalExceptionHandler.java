package com.iotmining.services.auth.exceptions;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

import com.iotmining.services.auth.controller.MobileAuthHandler;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.FieldError;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import lombok.extern.slf4j.Slf4j;

/**
 * Error answers for every controller. Requests in the mobile mode of login,
 * MFA verification, refresh and logout ({@link MobileAuthHandler#isMobileAuthRequest})
 * get {@code {statusCode, message}} with {@code Cache-Control: no-store}, like
 * the answers of the mobile handler itself; all other requests keep their shape.
 */
@RestControllerAdvice
@Slf4j
public class GlobalExceptionHandler {

    private static final String UNEXPECTED = "Something went wrong. Please try again later.";

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidationExceptions(MethodArgumentNotValidException ex,
                                                                          HttpServletRequest request) {
        if (MobileAuthHandler.isMobileAuthRequest(request)) {
            return MobileAuthHandler.error(HttpStatus.BAD_REQUEST, validationMessage(ex));
        }
        Map<String, Object> errors = new HashMap<>();
        errors.put("statusCode", HttpStatus.BAD_REQUEST.value());
        errors.put("error", "Validation Failed");
        ex.getBindingResult().getAllErrors().forEach(error -> {
            String fieldName = ((FieldError) error).getField();
            String errorMessage = error.getDefaultMessage();
            errors.put(fieldName, errorMessage);
        });
        return new ResponseEntity<>(errors, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(UserMessageException.class)
    public ResponseEntity<Map<String, Object>> handleUserMessageException(UserMessageException ex,
                                                                          HttpServletRequest request) {
        if (MobileAuthHandler.isMobileAuthRequest(request)) {
            return MobileAuthHandler.error(HttpStatus.BAD_REQUEST, ex.getUserMessage());
        }
        Map<String, Object> response = new HashMap<>();
        response.put("statusCode", HttpStatus.BAD_REQUEST.value());
        response.put("error", "User Error");
        response.put("message", ex.getUserMessage());

        return new ResponseEntity<>(response, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(RateLimitExceededException.class)
    public ResponseEntity<?> handleRateLimitExceededException(RateLimitExceededException ex,
                                                              HttpServletRequest request) {
        if (MobileAuthHandler.isMobileAuthRequest(request)) {
            return ex.getRetryAfter()
                    .map(MobileAuthHandler::tooManyRequests)
                    .orElseGet(() -> MobileAuthHandler.error(
                            HttpStatus.TOO_MANY_REQUESTS, MobileAuthHandler.TOO_MANY_REQUESTS));
        }
        ResponseEntity.BodyBuilder response = ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS);
        ex.getRetryAfterSeconds()
                .ifPresent(seconds -> response.header(HttpHeaders.RETRY_AFTER, String.valueOf(seconds)));
        return response.body(ex.getMessage());
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> handleAccessDeniedException(AccessDeniedException ex,
                                                                           HttpServletRequest request) {
        if (MobileAuthHandler.isMobileAuthRequest(request)) {
            return MobileAuthHandler.error(HttpStatus.FORBIDDEN, HttpStatus.FORBIDDEN.getReasonPhrase());
        }
        Map<String, Object> response = new HashMap<>();
        response.put("statusCode", HttpStatus.FORBIDDEN.value());
        response.put("error", "Forbidden");
        response.put("message", ex.getMessage());
        return new ResponseEntity<>(response, HttpStatus.FORBIDDEN);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleUnexpectedException(Exception ex, HttpServletRequest request) {
        if (MobileAuthHandler.isMobileAuthRequest(request)) {
            return mobileAnswer(ex);
        }
        log.error("Unhandled exception", ex);
        Map<String, Object> response = new HashMap<>();
        response.put("statusCode", HttpStatus.INTERNAL_SERVER_ERROR.value());
        response.put("error", "Internal Server Error");
        response.put("message", UNEXPECTED);
        return new ResponseEntity<>(response, HttpStatus.INTERNAL_SERVER_ERROR);
    }

    /**
     * Mobile mode: a request the framework rejects (unreadable body, wrong
     * method or media type) keeps its 4xx status; anything else is a 500.
     * The message never repeats the request.
     */
    private static ResponseEntity<Map<String, Object>> mobileAnswer(Exception ex) {
        if (ex instanceof HttpMessageNotReadableException) {
            log.warn("Mobile auth request rejected: body missing or not valid JSON");
            return MobileAuthHandler.error(HttpStatus.BAD_REQUEST, "Request body is missing or not valid JSON.");
        }
        if (ex instanceof ErrorResponse rejected && rejected.getStatusCode().is4xxClientError()) {
            HttpStatus status = HttpStatus.resolve(rejected.getStatusCode().value());
            if (status != null) {
                log.warn("Mobile auth request rejected with {}", status.value());
                return MobileAuthHandler.error(status, status.getReasonPhrase());
            }
        }
        log.error("Unhandled exception", ex);
        return MobileAuthHandler.error(HttpStatus.INTERNAL_SERVER_ERROR, UNEXPECTED);
    }

    /** Every violation as {@code field: message}, sorted, so the text does not depend on the validator's order. */
    private static String validationMessage(MethodArgumentNotValidException ex) {
        return ex.getBindingResult().getAllErrors().stream()
                .map(error -> error instanceof FieldError field
                        ? field.getField() + ": " + field.getDefaultMessage()
                        : error.getDefaultMessage())
                .sorted()
                .collect(Collectors.joining("; "));
    }
}
