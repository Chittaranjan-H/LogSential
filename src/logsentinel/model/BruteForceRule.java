package logsentinel.model;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Detects brute-force login attacks where one IP produces 5 or more failed logins within 60 seconds.
 * Emits at most one alert per IP for the earliest qualifying 60-second window.
 */
// OOP: inheritance and method overriding (extends AlertRule)
public class BruteForceRule extends AlertRule {

    // Minimum failed attempts needed to flag a brute-force attack
    private static final int FAILURE_THRESHOLD = 5;
    // Inclusive time window length in seconds
    private static final long WINDOW_SECONDS = 60L;

    /**
     * Creates the Brute force detection rule with High severity.
     */
    public BruteForceRule() {
        super(
                "Brute force",
                Severity.HIGH,
                "Block or rate-limit the source IP and review targeted accounts."
        );
    }

    /**
     * Groups failed attempts by IP and checks for 5 or more failures inside 60 seconds.
     */
    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        // FUNCTIONAL: filter to failed logins and group them by source IP address
        Map<String, List<LogEntry>> failuresByIp = entries.stream()
                .filter(entry -> !entry.isSuccess())
                .collect(Collectors.groupingBy(LogEntry::getIp));

        List<Alert> alerts = new ArrayList<Alert>();
        for (Map.Entry<String, List<LogEntry>> group : failuresByIp.entrySet()) {
            String ip = group.getKey();
            // Sort this IP's failures from earliest to latest before sliding the 60s window
            List<LogEntry> failures = group.getValue().stream()
                    .sorted(Comparator.comparing(LogEntry::getTimestamp))
                    .collect(Collectors.toList());

            for (int i = 0; i <= failures.size() - FAILURE_THRESHOLD; i++) {
                LocalDateTime windowStart = failures.get(i).getTimestamp();
                LocalDateTime windowEnd = windowStart.plusSeconds(WINDOW_SECONDS);
                LocalDateTime fifthTime = failures.get(i + FAILURE_THRESHOLD - 1).getTimestamp();

                if (!fifthTime.isAfter(windowStart.plusSeconds(WINDOW_SECONDS))) {
                    int countInWindow = countWithinWindow(failures, i, windowEnd);
                    String description = ip + " had " + countInWindow
                            + " failed logins within 60 seconds starting at " + windowStart + ".";
                    alerts.add(createAlert(ip, description, windowStart));
                    // Only one alert per IP, using the first qualifying window
                    break;
                }
            }
        }
        return alerts;
    }

    // Counts how many failed logins fall in [windowStart, windowEnd] for a clearer description
    private int countWithinWindow(List<LogEntry> failures, int startIndex, LocalDateTime windowEnd) {
        int count = 0;
        for (int j = startIndex; j < failures.size(); j++) {
            if (!failures.get(j).getTimestamp().isAfter(windowEnd)) {
                count++;
            } else {
                break;
            }
        }
        return count;
    }
}
