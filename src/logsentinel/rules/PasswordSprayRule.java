package logsentinel.rules;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Rule 2: Detects password-spraying attacks.
 * Triggers a HIGH alert when a single IP address fails to log in against
 * 5 or more distinct usernames within a 60-second window.
 */
public class PasswordSprayRule extends AlertRule {

    private static final int DISTINCT_USER_THRESHOLD = 5;
    private static final long WINDOW_SECONDS = 60;

    public PasswordSprayRule() {
        super("Password Spraying Detection", Severity.HIGH);
    }

    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        List<Alert> alerts = new ArrayList<>();
        Map<String, List<LogEntry>> failedByIp = groupFailedAttemptsByIp(entries);

        for (Map.Entry<String, List<LogEntry>> ipGroup : failedByIp.entrySet()) {
            String ipAddress = ipGroup.getKey();
            List<LogEntry> failures = ipGroup.getValue();

            int index = 0;
            while (index < failures.size()) {
                int windowEnd = findWindowEndIndex(failures, index, WINDOW_SECONDS);
                List<LogEntry> windowEntries = failures.subList(index, windowEnd);

                List<String> distinctUsers = windowEntries.stream()
                        .map(LogEntry::getUsername)
                        .distinct()
                        .collect(Collectors.toList());

                if (distinctUsers.size() >= DISTINCT_USER_THRESHOLD) {
                    LogEntry first = windowEntries.get(0);
                    LogEntry last = windowEntries.get(windowEntries.size() - 1);

                    String usernameSummary = "Multiple (" + distinctUsers.size() + " users)";

                    String description = distinctUsers.size()
                            + " distinct usernames targeted from IP " + ipAddress
                            + " within 60 seconds";

                    String explanation = "Source IP " + ipAddress + " failed to authenticate against "
                            + distinctUsers.size() + " distinct usernames ("
                            + String.join(", ", distinctUsers) + ") between "
                            + first.getFormattedTimestamp() + " and "
                            + last.getFormattedTimestamp() + ".";

                    String recommendedAction = "Block source IP " + ipAddress
                            + " at the firewall, enable multi-factor authentication (MFA), "
                            + "and check targeted accounts for weak or default passwords.";

                    alerts.add(new Alert(
                            getSeverity(),
                            getRuleName(),
                            usernameSummary,
                            ipAddress,
                            last.getTimestamp(),
                            description,
                            explanation,
                            recommendedAction
                    ));

                    // Jump past this detection window so overlapping sub-windows do not create duplicate alerts.
                    index = windowEnd;
                    continue;
                }
                index++;
            }
        }
        return alerts;
    }
}
