package logsentinel.model;

/**
 * Represents the severity levels assigned to intrusion alerts.
 * Declared from lowest (MEDIUM) to highest (CRITICAL) so ordinal order matches severity order.
 */
// OOP: enum representing a fixed set of severity constants with behavior
public enum Severity {
    MEDIUM("Medium"),
    HIGH("High"),
    CRITICAL("Critical");

    // Human-friendly text shown in the table, summary, and CSV export
    private final String label;

    // Constructor assigns the display label for each enum constant
    Severity(String label) {
        this.label = label;
    }

    /**
     * Returns the readable display label for this severity.
     *
     * @return severity label
     */
    public String getLabel() {
        return label;
    }

    /**
     * Checks whether this severity is equal to or higher than the given minimum level.
     *
     * @param minimum minimum severity threshold
     * @return true if this severity meets or exceeds the minimum
     */
    public boolean isAtLeast(Severity minimum) {
        return this.ordinal() >= minimum.ordinal();
    }

    @Override
    public String toString() {
        return label;
    }
}
