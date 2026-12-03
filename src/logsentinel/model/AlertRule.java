package logsentinel.model;

import java.time.LocalDateTime;

/**
 * Abstract base class shared by all intrusion detection rules.
 * Stores common rule metadata (name, severity, advice) and provides a helper to build alerts.
 */
// OOP: abstract class implementing Detector so subclasses share metadata and alert creation
public abstract class AlertRule implements Detector {

    private final String name;
    private final Severity severity;
    private final String advice;

    /**
     * Initializes the shared properties of a detection rule.
     *
     * @param name     exact rule name
     * @param severity severity level raised when this rule triggers
     * @param advice   recommended action shown in the details panel
     */
    protected AlertRule(String name, Severity severity, String advice) {
        this.name = name;
        this.severity = severity;
        this.advice = advice;
    }

    /**
     * Builds an Alert using this rule's fixed name, severity, and advice.
     *
     * @param source      IP address, username, or username @ IP
     * @param description explanation of what was observed
     * @param time        timestamp of the incident
     * @return constructed Alert object
     */
    protected Alert createAlert(String source, String description, LocalDateTime time) {
        return new Alert(severity, name, source, description, advice, time);
    }
}
