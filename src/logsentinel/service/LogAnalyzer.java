package logsentinel.service;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;
import logsentinel.rules.AlertRule;
import logsentinel.rules.BruteForceRule;
import logsentinel.rules.CompromiseRule;
import logsentinel.rules.OffHoursRule;
import logsentinel.rules.PasswordSprayRule;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Core detection engine and analytics service.
 * Demonstrates Polymorphism by running a list of AlertRule instances through their
 * common abstract parent type, and Functional Programming via Java 8 Streams.
 */
public class LogAnalyzer {

    private final List<AlertRule> rules;

    public LogAnalyzer() {
        this.rules = Collections.unmodifiableList(Arrays.asList(
                new BruteForceRule(),
                new PasswordSprayRule(),
                new OffHoursRule(),
                new CompromiseRule()
        ));
    }

    /**
     * Evaluates all registered detection rules polymorphically and sorts alerts
     * with the highest severity first.
     */
    public List<Alert> analyze(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }

        return rules.stream()
                .flatMap(rule -> rule.evaluate(entries).stream())
                .sorted()
                .collect(Collectors.toList());
    }

    /**
     * Filters alerts to include only those matching or exceeding the chosen severity.
     * Passing null returns all alerts.
     */
    public List<Alert> filterAlerts(List<Alert> alerts, Severity minimumSeverity) {
        if (alerts == null || alerts.isEmpty()) {
            return Collections.emptyList();
        }

        return alerts.stream()
                .filter(alert -> alert.getSeverity().isAtLeast(minimumSeverity))
                .sorted()
                .collect(Collectors.toList());
    }

    public long countSuccessfulLogins(List<LogEntry> entries) {
        if (entries == null) {
            return 0;
        }
        return entries.stream().filter(LogEntry::isSuccess).count();
    }

    public long countFailedLogins(List<LogEntry> entries) {
        if (entries == null) {
            return 0;
        }
        return entries.stream().filter(entry -> !entry.isSuccess()).count();
    }

    public long countUniqueIps(List<LogEntry> entries) {
        if (entries == null) {
            return 0;
        }
        return entries.stream().map(LogEntry::getIpAddress).distinct().count();
    }

    public long countUniqueUsernames(List<LogEntry> entries) {
        if (entries == null) {
            return 0;
        }
        return entries.stream().map(LogEntry::getUsername).distinct().count();
    }

    public long countAlertsBySeverity(List<Alert> alerts, Severity severity) {
        if (alerts == null || severity == null) {
            return 0;
        }
        return alerts.stream().filter(alert -> alert.getSeverity() == severity).count();
    }

    /**
     * Groups failed login attempts by hour of day (0-23) using Java 8 Streams.
     */
    public Map<Integer, Long> getHourlyFailedCounts(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyMap();
        }
        return entries.stream()
                .filter(entry -> !entry.isSuccess())
                .collect(Collectors.groupingBy(
                        entry -> entry.getTimestamp().getHour(),
                        Collectors.counting()
                ));
    }
}
