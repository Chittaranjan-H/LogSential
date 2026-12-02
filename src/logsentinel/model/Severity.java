package logsentinel.model;

/**
 * Represents the severity level of a security alert.
 * Each severity includes a human-readable label and a numeric priority
 * so alerts can be easily sorted and filtered from most severe to least severe.
 */
public enum Severity {
    CRITICAL("Critical", 3),
    HIGH("High", 2),
    MEDIUM("Medium", 1);

    private final String label;
    private final int priority;

    Severity(String label, int priority) {
        this.label = label;
        this.priority = priority;
    }

    public String getLabel() {
        return label;
    }

    public int getPriority() {
        return priority;
    }

    /**
     * Checks whether this severity is at least as severe as the given minimum severity.
     */
    public boolean isAtLeast(Severity minimum) {
        if (minimum == null) {
            return true;
        }
        return this.priority >= minimum.priority;
    }

    @Override
    public String toString() {
        return label;
    }
}
