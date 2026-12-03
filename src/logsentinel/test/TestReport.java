package logsentinel.test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Aggregates all TestResult entries and computes totals, pass rate, and duration using Java streams.
 */
public final class TestReport {

    // Percentage multiplier used to convert a ratio into 0..100%
    private static final double PERCENT_SCALE = 100.0;

    private final List<TestResult> results;
    private final DetectionMetrics detectionMetrics;
    private final long performanceMs;

    /**
     * Wraps test outcomes, detection quality metrics, and benchmark duration in an immutable report.
     *
     * @param results          executed test results
     * @param detectionMetrics ground-truth simulator metrics
     * @param performanceMs    duration in ms for analyzing 100,000 entries
     */
    public TestReport(List<TestResult> results, DetectionMetrics detectionMetrics, long performanceMs) {
        this.results = Collections.unmodifiableList(new ArrayList<TestResult>(results));
        this.detectionMetrics = detectionMetrics;
        this.performanceMs = performanceMs;
    }

    /** Returns the detection metrics snapshot included in this report. */
    public DetectionMetrics getDetectionMetrics() {
        return detectionMetrics;
    }

    /** Returns the 100,000-entry benchmark duration in milliseconds. */
    public long getPerformanceMs() {
        return performanceMs;
    }

    /** Formats the standard 100,000-entry benchmark line. */
    public String formatPerformanceLine() {
        return "Analysis of 100000 entries took " + performanceMs + " ms";
    }

    /** Returns an unmodifiable list of all executed test results. */
    public List<TestResult> getResults() {
        return results;
    }

    /** Returns the total number of tests in this report. */
    public int getTotal() {
        return results.size();
    }

    /** Counts passing tests using a Java stream filter. */
    public long getPassedCount() {
        // FUNCTIONAL: filter passing results and count them
        return results.stream()
                .filter(TestResult::isPassed)
                .count();
    }

    /** Counts failing tests using a Java stream filter. */
    public long getFailedCount() {
        // FUNCTIONAL: filter failing results and count them
        return results.stream()
                .filter(result -> !result.isPassed())
                .count();
    }

    /** Computes the pass percentage (0.0 to 100.0). */
    public double getPassRate() {
        int total = getTotal();
        if (total == 0) {
            return 0.0;
        }
        return (getPassedCount() * PERCENT_SCALE) / total;
    }

    /** Sums individual test durations in milliseconds using mapToLong and sum. */
    public long getTotalDurationMs() {
        // FUNCTIONAL: map each TestResult to its duration and sum all durations
        return results.stream()
                .mapToLong(TestResult::getDurationMs)
                .sum();
    }

    /** Formats the standard one-line summary string shown in console output and the UI dialog. */
    public String formatSummaryLine() {
        return String.format(
                Locale.US,
                "Tests: %d | Passed: %d | Failed: %d | Pass rate: %.1f%% | Time: %d ms",
                getTotal(),
                getPassedCount(),
                getFailedCount(),
                getPassRate(),
                getTotalDurationMs()
        );
    }
}
