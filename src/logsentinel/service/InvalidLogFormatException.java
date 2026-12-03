package logsentinel.service;

/**
 * Checked exception thrown when a CSV log line violates the expected format or field rules.
 * Exception messages begin with "Line N:" so users can locate the bad line immediately.
 */
// OOP: custom checked exception extending Exception
public class InvalidLogFormatException extends Exception {

    // Serialization version ID required by Exception subclasses
    private static final long serialVersionUID = 1L;

    /**
     * Creates an exception explaining the line number and formatting error.
     *
     * @param message descriptive error beginning with "Line N:"
     */
    public InvalidLogFormatException(String message) {
        super(message);
    }

    /**
     * Creates an exception with both a descriptive message and underlying cause.
     *
     * @param message descriptive error beginning with "Line N:"
     * @param cause   original parsing exception
     */
    public InvalidLogFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}
