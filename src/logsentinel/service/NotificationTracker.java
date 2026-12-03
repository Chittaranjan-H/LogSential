package logsentinel.service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import logsentinel.model.Alert;

/**
 * Tracks alert identity keys already seen so live dashboard updates only notify on brand-new alerts.
 * Prevents duplicate banners or popups when additional login attempts arrive later.
 */
public class NotificationTracker {

    private final Set<String> seenKeys = new HashSet<String>();

    /**
     * Returns all alerts from the given list that have not been seen yet, and marks them as seen.
     *
     * @param all current alerts computed for the store
     * @return newly discovered alerts only
     */
    public List<Alert> findNew(List<Alert> all) {
        List<Alert> newlyFound = new ArrayList<Alert>();
        if (all == null) {
            return newlyFound;
        }
        for (Alert alert : all) {
            String key = alert.getIdentityKey();
            if (seenKeys.add(key)) {
                newlyFound.add(alert);
            }
        }
        return newlyFound;
    }

    /**
     * Marks all provided alerts as already seen without returning notifications.
     * Used after loading a file, running Simulate Attack, or clearing the store.
     *
     * @param all alerts currently present after a bulk replacement
     */
    public void markAllSeen(List<Alert> all) {
        if (all == null) {
            return;
        }
        for (Alert alert : all) {
            seenKeys.add(alert.getIdentityKey());
        }
    }
}
