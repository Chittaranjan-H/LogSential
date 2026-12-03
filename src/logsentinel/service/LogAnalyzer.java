package logsentinel.service;

import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import logsentinel.model.Alert;
import logsentinel.model.AlertRule;
import logsentinel.model.BruteForceRule;
import logsentinel.model.CompromiseRule;
import logsentinel.model.LogEntry;
import logsentinel.model.LogSummary;
import logsentinel.model.OffHoursRule;
import logsentinel.model.PasswordSprayRule;
import logsentinel.model.Severity;

/**
 * Coordinates intrusion detection by running all registered AlertRule objects against log entries.
 * Also builds summary statistics and hourly failure distributions using Java streams.
 */
public class LogAnalyzer {

    // Total number of hours in a day (0 through 23) for the hourly chart map
    private static final int HOURS_IN_DAY = 24;

    // OOP: polymorphism - holds AlertRule base references pointing to four concrete rule subclasses
    private final List<AlertRule> rules;

    /**
     * Initializes the analyzer with all four standard intrusion detection rules.
     */
    public LogAnalyzer() {
        this.rules = Collections.unmodifiableList(Arrays.asList(
                new BruteForceRule(),
                new PasswordSprayRule(),
                new OffHoursRule(),
                new CompromiseRule()
        ));
    }

    /**
     * Evaluates every detection rule against the log entries and returns sorted alerts.
     *
     * @param entries parsed or live login entries
     * @return alerts sorted Critical first, then High, then Medium, and earliest time first
     */
    // OOP: method overloading (analyzes with no minimum filter)
    public List<Alert> analyze(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }

        // FUNCTIONAL: flatMap combines each rule's alerts into one stream, then sorts by severity desc and time asc
        return rules.stream()
                .flatMap(rule -> rule.evaluate(entries).stream())
                .sorted(Comparator.comparing(Alert::getSeverity)
                        .reversed()
                        .thenComparing(Alert::getTime))
                .collect(Collectors.toList());
    }

    /**
     * Analyzes log entries and returns only alerts meeting the given minimum severity.
     *
     * @param entries parsed or live login entries
     * @param minimum minimum severity threshold to keep
     * @return filtered and sorted alerts
     */
    // OOP: method overloading (same method name with an extra Severity filter parameter)
    public List<Alert> analyze(List<LogEntry> entries, Severity minimum) {
        List<Alert> allAlerts = analyze(entries);
        if (minimum == null) {
            return allAlerts;
        }
        // FUNCTIONAL: keep only alerts whose severity is at least the chosen minimum
        return allAlerts.stream()
                .filter(alert -> alert.getSeverity().isAtLeast(minimum))
                .collect(Collectors.toList());
    }

    /**
     * Computes summary counts and a 24-hour map of failed logins per hour.
     *
     * @param entries   all log entries in the store
     * @param allAlerts all unfiltered alerts produced for those entries
     * @return immutable LogSummary snapshot
     */
    public LogSummary summarize(List<LogEntry> entries, List<Alert> allAlerts) {
        // FUNCTIONAL: count failed logins using filter and count
        long failedLogins = entries.stream()
                .filter(entry -> !entry.isSuccess())
                .count();

        // FUNCTIONAL: count distinct IP addresses using map, distinct, and count
        long distinctIps = entries.stream()
                .map(LogEntry::getIp)
                .distinct()
                .count();

        // FUNCTIONAL: count distinct usernames using map, distinct, and count
        long distinctUsers = entries.stream()
                .map(LogEntry::getUsername)
                .distinct()
                .count();

        // FUNCTIONAL: group all alerts by severity and count each severity
        Map<Severity, Long> alertCounts = allAlerts.stream()
                .collect(Collectors.groupingBy(Alert::getSeverity, Collectors.counting()));

        // FUNCTIONAL: group failed logins by hour of day (0..23) and count each hour
        Map<Integer, Long> rawHourlyFailures = entries.stream()
                .filter(entry -> !entry.isSuccess())
                .collect(Collectors.groupingBy(
                        entry -> entry.getTimestamp().getHour(),
                        Collectors.counting()));

        Map<Integer, Long> failuresPerHour = buildCompleteHourlyMap(rawHourlyFailures);

        return new LogSummary(
                entries.size(),
                failedLogins,
                distinctIps,
                distinctUsers,
                allAlerts.size(),
                alertCounts.getOrDefault(Severity.CRITICAL, 0L),
                alertCounts.getOrDefault(Severity.HIGH, 0L),
                alertCounts.getOrDefault(Severity.MEDIUM, 0L),
                failuresPerHour
        );
    }

    // Ensures all 24 hours (0..23) exist in the map so the chart and tests always see 24 keys
    private Map<Integer, Long> buildCompleteHourlyMap(Map<Integer, Long> rawCounts) {
        Map<Integer, Long> complete = new LinkedHashMap<Integer, Long>();
        for (int hour = 0; hour < HOURS_IN_DAY; hour++) {
            complete.put(hour, rawCounts.getOrDefault(hour, 0L));
        }
        return complete;
    }
}
