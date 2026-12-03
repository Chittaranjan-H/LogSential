package logsentinel.model;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Detects password spraying attacks where a single IP fails against 5 or more distinct usernames.
 * Emits one alert per offending IP using the timestamp of that IP's earliest failure.
 */
// OOP: inheritance and method overriding (extends AlertRule)
public class PasswordSprayRule extends AlertRule {

    // Minimum number of distinct targeted usernames required to trigger this rule
    private static final long DISTINCT_USER_THRESHOLD = 5L;

    /**
     * Creates the Password spraying rule with High severity.
     */
    public PasswordSprayRule() {
        super(
                "Password spraying",
                Severity.HIGH,
                "Block the offending IP and alert targeted users to strengthen weak passwords."
        );
    }

    /**
     * Groups failed logins by IP and counts distinct usernames targeted by each IP.
     */
    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        // FUNCTIONAL: filter failed logins and group by source IP address
        Map<String, List<LogEntry>> failuresByIp = entries.stream()
                .filter(entry -> !entry.isSuccess())
                .collect(Collectors.groupingBy(LogEntry::getIp));

        List<Alert> alerts = new ArrayList<Alert>();
        for (Map.Entry<String, List<LogEntry>> group : failuresByIp.entrySet()) {
            String ip = group.getKey();
            List<LogEntry> ipFailures = group.getValue();

            // FUNCTIONAL: map to username, keep distinct names, and count them
            long distinctUsers = ipFailures.stream()
                    .map(LogEntry::getUsername)
                    .distinct()
                    .count();

            if (distinctUsers >= DISTINCT_USER_THRESHOLD) {
                LocalDateTime earliestTime = ipFailures.stream()
                        .map(LogEntry::getTimestamp)
                        .min(Comparator.<LocalDateTime>naturalOrder())
                        .get();

                String description = ip + " failed to log in against " + distinctUsers
                        + " different usernames.";
                alerts.add(createAlert(ip, description, earliestTime));
            }
        }
        return alerts;
    }
}
