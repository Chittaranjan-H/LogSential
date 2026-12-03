package logsentinel.model;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Detects a potentially compromised account when a user succeeds after 5 or more consecutive failures.
 * Failures for the user are counted across all IPs in time order, and any success resets the count.
 */
// OOP: inheritance and method overriding (extends AlertRule)
public class CompromiseRule extends AlertRule {

    // Minimum consecutive failed logins before a success triggers a Critical alert
    private static final int CONSECUTIVE_FAILURE_THRESHOLD = 5;

    /**
     * Creates the Possible compromised account rule with Critical severity.
     */
    public CompromiseRule() {
        super(
                "Possible compromised account",
                Severity.CRITICAL,
                "Reset the user's password immediately, revoke active sessions, and verify account activity."
        );
    }

    /**
     * Groups all entries by username, sorts each user's timeline, and tracks consecutive failures.
     */
    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        // FUNCTIONAL: group all login entries by username across every source IP
        Map<String, List<LogEntry>> entriesByUser = entries.stream()
                .collect(Collectors.groupingBy(LogEntry::getUsername));

        List<Alert> alerts = new ArrayList<Alert>();
        for (Map.Entry<String, List<LogEntry>> group : entriesByUser.entrySet()) {
            String username = group.getKey();
            // Sort chronologically so consecutive failures are counted in real time order
            List<LogEntry> timeline = group.getValue().stream()
                    .sorted(Comparator.comparing(LogEntry::getTimestamp))
                    .collect(Collectors.toList());

            int consecutiveFailures = 0;
            for (LogEntry entry : timeline) {
                if (!entry.isSuccess()) {
                    consecutiveFailures++;
                } else {
                    if (consecutiveFailures >= CONSECUTIVE_FAILURE_THRESHOLD) {
                        String description = "Account '" + username + "' logged in successfully from "
                                + entry.getIp() + " after " + consecutiveFailures
                                + " consecutive failed attempts.";
                        alerts.add(createAlert(username, description, entry.getTimestamp()));
                    }
                    // Any successful login resets the consecutive failure streak
                    consecutiveFailures = 0;
                }
            }
        }
        return alerts;
    }
}
