package logsentinel.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Immutable snapshot of statistics computed from log entries and alerts.
 * Used to populate the dashboard summary line and the 24-hour failed-login bar chart.
 */
// OOP: immutable data summary object using encapsulation
public final class LogSummary {

    private final int totalEntries;
    private final long failedLogins;
    private final long distinctIps;
    private final long distinctUsers;
    private final int totalAlerts;
    private final long criticalCount;
    private final long highCount;
    private final long mediumCount;
    private final Map<Integer, Long> failuresPerHour;

    /**
     * Constructs an immutable LogSummary with defensive wrapping of the hourly map.
     */
    public LogSummary(
            int totalEntries,
            long failedLogins,
            long distinctIps,
            long distinctUsers,
            int totalAlerts,
            long criticalCount,
            long highCount,
            long mediumCount,
            Map<Integer, Long> failuresPerHour) {
        this.totalEntries = totalEntries;
        this.failedLogins = failedLogins;
        this.distinctIps = distinctIps;
        this.distinctUsers = distinctUsers;
        this.totalAlerts = totalAlerts;
        this.criticalCount = criticalCount;
        this.highCount = highCount;
        this.mediumCount = mediumCount;
        this.failuresPerHour = Collections.unmodifiableMap(new LinkedHashMap<Integer, Long>(failuresPerHour));
    }

    /** Returns the total number of log entries analyzed. */
    public int getTotalEntries() {
        return totalEntries;
    }

    /** Returns the count of failed login attempts. */
    public long getFailedLogins() {
        return failedLogins;
    }

    /** Returns the number of distinct IP addresses seen in the log. */
    public long getDistinctIps() {
        return distinctIps;
    }

    /** Returns the number of distinct usernames seen in the log. */
    public long getDistinctUsers() {
        return distinctUsers;
    }

    /** Returns the total number of alerts generated across all severities. */
    public int getTotalAlerts() {
        return totalAlerts;
    }

    /** Returns the count of Critical alerts. */
    public long getCriticalCount() {
        return criticalCount;
    }

    /** Returns the count of High alerts. */
    public long getHighCount() {
        return highCount;
    }

    /** Returns the count of Medium alerts. */
    public long getMediumCount() {
        return mediumCount;
    }

    /** Returns a 24-key map (hours 0 to 23) of failed login counts per hour. */
    public Map<Integer, Long> getFailuresPerHour() {
        return failuresPerHour;
    }
}
