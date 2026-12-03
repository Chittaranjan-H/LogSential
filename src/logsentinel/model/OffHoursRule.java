package logsentinel.model;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Detects successful logins occurring during off-hours between 00:00:00 and 04:59:59.
 * Failed login attempts never trigger this rule.
 */
// OOP: inheritance and method overriding (extends AlertRule)
public class OffHoursRule extends AlertRule {

    // Inclusive hour range for off-hours activity (00:00:00 to 04:59:59)
    private static final int START_HOUR = 0;
    private static final int END_HOUR_INCLUSIVE = 4;

    /**
     * Creates the Off-hours login rule with Medium severity.
     */
    public OffHoursRule() {
        super(
                "Off-hours login",
                Severity.MEDIUM,
                "Confirm with the user that this late-night login was authorized."
        );
    }

    /**
     * Filters for successful logins during hours 0..4 and maps each to an Alert.
     */
    @Override
    public List<Alert> evaluate(List<LogEntry> entries) {
        // FUNCTIONAL: filter successful off-hours logins and map each entry to an Alert
        return entries.stream()
                .filter(LogEntry::isSuccess)
                .filter(this::isOffHours)
                .map(entry -> createAlert(
                        entry.getUsername() + " @ " + entry.getIp(),
                        "Successful login during off-hours (00:00-04:59) by "
                                + entry.getUsername() + " from " + entry.getIp() + ".",
                        entry.getTimestamp()))
                .collect(Collectors.toList());
    }

    // Checks whether the entry hour falls in 0..4 (05:00:00 is normal hours)
    private boolean isOffHours(LogEntry entry) {
        int hour = entry.getTimestamp().getHour();
        return hour >= START_HOUR && hour <= END_HOUR_INCLUSIVE;
    }
}
