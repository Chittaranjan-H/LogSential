package logsentinel.rules;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;

import java.time.Duration;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Abstract base class for all intrusion detection rules.
 * Demonstrates OOP Inheritance and Polymorphism: the detection engine evaluates
 * a collection of AlertRule objects uniformly through this common parent type.
 */
public abstract class AlertRule {

    private final String ruleName;
    private final Severity severity;

    protected AlertRule(String ruleName, Severity severity) {
        this.ruleName = ruleName;
        this.severity = severity;
    }

    public String getRuleName() {
        return ruleName;
    }

    public Severity getSeverity() {
        return severity;
    }

    /**
     * Analyzes the provided login entries and returns any generated security alerts.
     */
    public abstract List<Alert> evaluate(List<LogEntry> entries);

    /**
     * Returns a chronologically sorted copy of the input entries using Java 8 Streams.
     */
    protected List<LogEntry> sortByTimestamp(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }
        return entries.stream()
                .sorted(Comparator.comparing(LogEntry::getTimestamp))
                .collect(Collectors.toList());
    }

    /**
     * Groups failed login attempts by source IP address, keeping each IP's list sorted by time.
     */
    protected Map<String, List<LogEntry>> groupFailedAttemptsByIp(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyMap();
        }
        return entries.stream()
                .filter(entry -> !entry.isSuccess())
                .sorted(Comparator.comparing(LogEntry::getTimestamp))
                .collect(Collectors.groupingBy(LogEntry::getIpAddress));
    }

    /**
     * Finds the exclusive end index of all entries occurring within windowSeconds
     * from the entry at startIndex. Assumes the list is sorted chronologically.
     */
    protected int findWindowEndIndex(List<LogEntry> sortedEntries, int startIndex, long windowSeconds) {
        LogEntry startEntry = sortedEntries.get(startIndex);
        int endIndex = startIndex + 1;
        while (endIndex < sortedEntries.size()) {
            long seconds = Duration.between(
                    startEntry.getTimestamp(),
                    sortedEntries.get(endIndex).getTimestamp()
            ).getSeconds();
            if (seconds > windowSeconds) {
                break;
            }
            endIndex++;
        }
        return endIndex;
    }
}
