package logsentinel.rules;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Rule 4: Detects possible account compromise.
 * Triggers a CRITICAL alert when a user experiences 5 or more consecutive failed
 * login attempts followed by a successful login. Each successful login resets the counter.
 */
public class CompromiseRule extends AlertRule {

    private static final int CONSECUTIVE_FAILURE_THRESHOLD = 5;

    public CompromiseRule() {
        super("Possible Account Compromise", Severity.CRITICAL);
    }

    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }

        List<Alert> alerts = new ArrayList<>();
        // Group chronologically sorted entries by username using Streams.
        Map<String, List<LogEntry>> entriesByUser = sortByTimestamp(entries).stream()
                .collect(Collectors.groupingBy(LogEntry::getUsername));

        for (Map.Entry<String, List<LogEntry>> userGroup : entriesByUser.entrySet()) {
            String username = userGroup.getKey();
            List<LogEntry> userEntries = userGroup.getValue();

            int consecutiveFailures = 0;

            for (LogEntry entry : userEntries) {
                if (!entry.isSuccess()) {
                    consecutiveFailures++;
                } else {
                    if (consecutiveFailures >= CONSECUTIVE_FAILURE_THRESHOLD) {
                        String description = "Successful login for '" + username
                                + "' after " + consecutiveFailures + " consecutive failures";

                        String explanation = "Account '" + username + "' had " + consecutiveFailures
                                + " consecutive failed login attempts before a successful login from IP "
                                + entry.getIpAddress() + " at " + entry.getFormattedTimestamp()
                                + ". This pattern strongly suggests guessed or compromised credentials.";

                        String recommendedAction = "Immediately lock account '" + username
                                + "', revoke active sessions, force a password reset, and inspect actions from IP "
                                + entry.getIpAddress() + ".";

                        alerts.add(new Alert(
                                getSeverity(),
                                getRuleName(),
                                username,
                                entry.getIpAddress(),
                                entry.getTimestamp(),
                                description,
                                explanation,
                                recommendedAction
                        ));
                    }
                    // Every successful login resets the consecutive failure sequence.
                    consecutiveFailures = 0;
                }
            }
        }
        return alerts;
    }
}
