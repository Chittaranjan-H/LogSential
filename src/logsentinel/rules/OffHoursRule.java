package logsentinel.rules;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;

import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Rule 3: Detects successful logins occurring during off-hours (00:00:00 to 04:59:59).
 * Uses Java 8 Streams and lambda filters to evaluate matching successful login entries.
 */
public class OffHoursRule extends AlertRule {

    private static final int OFF_HOURS_START = 0;
    private static final int OFF_HOURS_END_EXCLUSIVE = 5;

    public OffHoursRule() {
        super("Off-Hours Login Detection", Severity.MEDIUM);
    }

    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }

        return sortByTimestamp(entries).stream()
                .filter(LogEntry::isSuccess)
                .filter(entry -> isOffHours(entry.getTimestamp().getHour()))
                .map(this::createOffHoursAlert)
                .collect(Collectors.toList());
    }

    private boolean isOffHours(int hour) {
        return hour >= OFF_HOURS_START && hour < OFF_HOURS_END_EXCLUSIVE;
    }

    private Alert createOffHoursAlert(LogEntry entry) {
        String description = "Successful login by '" + entry.getUsername()
                + "' during off-hours (" + entry.getTimestamp().toLocalTime() + ")";

        String explanation = "User '" + entry.getUsername() + "' successfully authenticated from IP "
                + entry.getIpAddress() + " at " + entry.getFormattedTimestamp()
                + ", which falls within the restricted 12:00 AM - 4:59:59 AM off-hours window.";

        String recommendedAction = "Confirm with user '" + entry.getUsername()
                + "' that this after-hours access was authorized and review recent session activity.";

        return new Alert(
                getSeverity(),
                getRuleName(),
                entry.getUsername(),
                entry.getIpAddress(),
                entry.getTimestamp(),
                description,
                explanation,
                recommendedAction
        );
    }
}
