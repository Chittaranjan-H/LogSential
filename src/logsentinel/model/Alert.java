package logsentinel.model;

import java.time.LocalDateTime;
import java.util.Objects;

/**
 * Represents a security alert produced when a detection rule identifies suspicious activity.
 * Implements Exportable so alerts can be serialized directly to CSV, and Comparable
 * to support sorting by severity and timestamp.
 */
public class Alert implements Exportable, Comparable<Alert> {

    private static final String[] CSV_HEADERS = {
        "Severity", "Rule Name", "Username", "IP Address",
        "Timestamp", "Description", "Recommended Action"
    };

    private final Severity severity;
    private final String ruleName;
    private final String username;
    private final String sourceIp;
    private final LocalDateTime timestamp;
    private final String description;
    private final String explanation;
    private final String recommendedAction;

    public Alert(Severity severity,
                 String ruleName,
                 String username,
                 String sourceIp,
                 LocalDateTime timestamp,
                 String description,
                 String explanation,
                 String recommendedAction) {
        this.severity = Objects.requireNonNull(severity, "Severity cannot be null");
        this.ruleName = Objects.requireNonNull(ruleName, "Rule name cannot be null");
        this.username = username == null ? "-" : username;
        this.sourceIp = Objects.requireNonNull(sourceIp, "Source IP cannot be null");
        this.timestamp = Objects.requireNonNull(timestamp, "Timestamp cannot be null");
        this.description = Objects.requireNonNull(description, "Description cannot be null");
        this.explanation = Objects.requireNonNull(explanation, "Explanation cannot be null");
        this.recommendedAction = Objects.requireNonNull(recommendedAction, "Recommended action cannot be null");
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getRuleName() {
        return ruleName;
    }

    public String getUsername() {
        return username;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public String getFormattedTimestamp() {
        return timestamp.format(LogEntry.TIMESTAMP_FORMATTER);
    }

    public String getDescription() {
        return description;
    }

    public String getExplanation() {
        return explanation;
    }

    public String getRecommendedAction() {
        return recommendedAction;
    }

    @Override
    public String[] getCsvHeaders() {
        return CSV_HEADERS.clone();
    }

    @Override
    public String[] toCsvFields() {
        return new String[] {
            severity.getLabel(),
            ruleName,
            username,
            sourceIp,
            getFormattedTimestamp(),
            description,
            recommendedAction
        };
    }

    /**
     * Orders alerts from highest severity to lowest, breaking ties by most recent timestamp first.
     */
    @Override
    public int compareTo(Alert other) {
        int severityCompare = Integer.compare(other.severity.getPriority(), this.severity.getPriority());
        if (severityCompare != 0) {
            return severityCompare;
        }
        return other.timestamp.compareTo(this.timestamp);
    }
}
