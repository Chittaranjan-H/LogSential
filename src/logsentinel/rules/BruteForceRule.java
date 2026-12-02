package logsentinel.rules;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Rule 1: Detects brute-force login attempts.
 * Triggers a HIGH alert when 5 or more failed attempts originate from the same
 * IP address within a 60-second window (without spreading across 5+ distinct usernames).
 */
public class BruteForceRule extends AlertRule {

    private static final int FAILURE_THRESHOLD = 5;
    private static final long WINDOW_SECONDS = 60;
    private static final int SPRAY_USER_THRESHOLD = 5;

    public BruteForceRule() {
        super("Brute Force Detection", Severity.HIGH);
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

                if (windowEntries.size() >= FAILURE_THRESHOLD) {
                    List<String> distinctUsers = windowEntries.stream()
                            .map(LogEntry::getUsername)
                            .distinct()
                            .collect(Collectors.toList());

                    // Skip windows with 5+ distinct usernames, which belong to Password Spraying.
                    if (distinctUsers.size() < SPRAY_USER_THRESHOLD) {
                        LogEntry first = windowEntries.get(0);
                        LogEntry last = windowEntries.get(windowEntries.size() - 1);

                        String targetUser = distinctUsers.size() == 1
                                ? distinctUsers.get(0)
                                : "Multiple (" + distinctUsers.size() + " users)";

                        String description = windowEntries.size()
                                + " failed login attempts from IP " + ipAddress
                                + " within 60 seconds";

                        String explanation = "Detected " + windowEntries.size()
                                + " failed login attempts from source IP " + ipAddress
                                + " between " + first.getFormattedTimestamp()
                                + " and " + last.getFormattedTimestamp()
                                + " targeting account(s): " + String.join(", ", distinctUsers) + ".";

                        String recommendedAction = "Temporarily block or rate-limit IP " + ipAddress
                                + ", enforce account lockout policies, and verify targeted account logs.";

                        alerts.add(new Alert(
                                getSeverity(),
                                getRuleName(),
                                targetUser,
                                ipAddress,
                                last.getTimestamp(),
                                description,
                                explanation,
                                recommendedAction
                        ));

                        // Advance past the detected burst to avoid duplicate alerts for the same window.
                        index = windowEnd;
                        continue;
                    }
                }
                index++;
            }
        }
        return alerts;
    }
}
