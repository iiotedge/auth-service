package com.iotmining.services.auth.services;

import java.util.Objects;
import java.util.UUID;

/**
 * Mobile sessions of a user have ended: the one on a device, or all of them.
 * Published inside the transaction that ends them; listeners that act on
 * other services wait until it is committed.
 *
 * @param userId   the user
 * @param deviceId the device ({@code X-Device-Id}), or null for every device
 *                 of the user
 */
public record MobileSessionsEnded(UUID userId, String deviceId) {

    public MobileSessionsEnded {
        Objects.requireNonNull(userId, "userId");
    }

    public static MobileSessionsEnded onDevice(UUID userId, String deviceId) {
        return new MobileSessionsEnded(userId, Objects.requireNonNull(deviceId, "deviceId"));
    }

    public static MobileSessionsEnded onAllDevices(UUID userId) {
        return new MobileSessionsEnded(userId, null);
    }

    public boolean allDevices() {
        return deviceId == null;
    }
}
