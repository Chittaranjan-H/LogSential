package logsentinel.test;

/**
 * Immutable outcome of a single self-test execution.
 * Stores the test ID, human-readable name, pass/fail flag, failure message, and runtime in milliseconds.
 */
// OOP: encapsulation of individual test outcomes
public final class TestResult {

    private final String id;
    private final String name;
    private final boolean passed;
    private final String message;
    private final long durationMs;

    /**
     * Creates a TestResult record.
     *
     * @param id         short test identifier such as L01
     * @param name       brief test description
     * @param passed     true if the assertion succeeded
     * @param message    empty string when passed, or failure details when failed
     * @param durationMs elapsed execution time in milliseconds
     */
    public TestResult(String id, String name, boolean passed, String message, long durationMs) {
        this.id = id;
        this.name = name;
        this.passed = passed;
        this.message = message == null ? "" : message;
        this.durationMs = durationMs;
    }

    /** Returns the test identifier (e.g., L01, P02). */
    public String getId() {
        return id;
    }

    /** Returns the descriptive test name. */
    public String getName() {
        return name;
    }

    /** Returns true if the test passed. */
    public boolean isPassed() {
        return passed;
    }

    /** Returns the failure reason, or an empty string if passed. */
    public String getMessage() {
        return message;
    }

    /** Returns the execution duration in milliseconds. */
    public long getDurationMs() {
        return durationMs;
    }
}
