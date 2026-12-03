package logsentinel.test;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import logsentinel.model.Alert;
import logsentinel.service.LogAnalyzer;
import logsentinel.service.LogSimulator;

/**
 * Evaluates intrusion detection quality against ground-truth simulator alerts.
 * Computes true positives, false positives, false negatives, precision, recall, F1, and benign false alarms.
 */
public final class DetectionMetrics {

    private final int truePositives;
    private final int falsePositives;
    private final int falseNegatives;
    private final double precision;
    private final double recall;
    private final double f1;
    private final int benignFalseAlarms;

    // Private constructor stores computed detection statistics
    private DetectionMetrics(
            int truePositives,
            int falsePositives,
            int falseNegatives,
            double precision,
            double recall,
            double f1,
            int benignFalseAlarms) {
        this.truePositives = truePositives;
        this.falsePositives = falsePositives;
        this.falseNegatives = falseNegatives;
        this.precision = precision;
        this.recall = recall;
        this.f1 = f1;
        this.benignFalseAlarms = benignFalseAlarms;
    }

    /**
     * Runs the analyzer on the standard simulated attack log and benign near-miss log.
     *
     * @return DetectionMetrics comparing found alerts with expectedAlertKeys()
     */
    public static DetectionMetrics evaluateSimulator() {
        LogSimulator simulator = new LogSimulator();
        LogAnalyzer analyzer = new LogAnalyzer();

        List<Alert> foundAlerts = analyzer.analyze(simulator.generate());
        // FUNCTIONAL: convert each alert into its ruleName|source key using map and collect to a Set
        Set<String> foundKeys = foundAlerts.stream()
                .map(alert -> alert.getRuleName() + "|" + alert.getSource())
                .collect(Collectors.toCollection(LinkedHashSet::new));

        int benignAlarms = analyzer.analyze(simulator.generateBenign()).size();
        return compute(simulator.expectedAlertKeys(), foundKeys, benignAlarms);
    }

    /**
     * Computes precision, recall, and F1 from expected and found alert key sets.
     *
     * @param expectedKeys      ground-truth alert keys
     * @param foundKeys         alert keys produced by the analyzer
     * @param benignFalseAlarms number of alerts raised on benign near-miss data
     * @return computed DetectionMetrics
     */
    public static DetectionMetrics compute(
            Set<String> expectedKeys,
            Set<String> foundKeys,
            int benignFalseAlarms) {
        int tp = 0;
        int fp = 0;
        int fn = 0;

        for (String key : foundKeys) {
            if (expectedKeys.contains(key)) {
                tp++;
            } else {
                fp++;
            }
        }
        for (String key : expectedKeys) {
            if (!foundKeys.contains(key)) {
                fn++;
            }
        }

        // If denominator is zero, nothing was flagged or expected, so define precision/recall as 1.0
        double precision = (tp + fp == 0) ? 1.0 : ((double) tp / (tp + fp));
        double recall = (tp + fn == 0) ? 1.0 : ((double) tp / (tp + fn));
        double f1 = (precision + recall == 0.0) ? 0.0 : (2.0 * precision * recall / (precision + recall));

        return new DetectionMetrics(tp, fp, fn, precision, recall, f1, benignFalseAlarms);
    }

    /** Returns true positive count. */
    public int getTruePositives() {
        return truePositives;
    }

    /** Returns false positive count. */
    public int getFalsePositives() {
        return falsePositives;
    }

    /** Returns false negative count. */
    public int getFalseNegatives() {
        return falseNegatives;
    }

    /** Returns precision score in [0.0, 1.0]. */
    public double getPrecision() {
        return precision;
    }

    /** Returns recall score in [0.0, 1.0]. */
    public double getRecall() {
        return recall;
    }

    /** Returns F1 score in [0.0, 1.0]. */
    public double getF1() {
        return f1;
    }

    /** Returns number of false alarms triggered on benign near-miss entries. */
    public int getBenignFalseAlarms() {
        return benignFalseAlarms;
    }

    /** Formats all detection metrics into one readable summary line. */
    public String formatMetricsLine() {
        return String.format(
                Locale.US,
                "Detection metrics: TP=%d, FP=%d, FN=%d, Precision=%.2f, Recall=%.2f, F1=%.2f, Benign false alarms=%d",
                truePositives,
                falsePositives,
                falseNegatives,
                precision,
                recall,
                f1,
                benignFalseAlarms
        );
    }
}
