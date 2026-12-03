package logsentinel.test;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.LogSummary;
import logsentinel.model.Severity;
import logsentinel.service.AlertExporter;
import logsentinel.service.DemoAccountService;
import logsentinel.service.InvalidLogFormatException;
import logsentinel.service.LiveLogStore;
import logsentinel.service.LogAnalyzer;
import logsentinel.service.LogParser;
import logsentinel.service.LogSimulator;
import logsentinel.service.NotificationTracker;
import logsentinel.util.HashUtils;

/**
 * Self-contained unit and integration test runner using plain Java (no JUnit).
 * Executes all required test cases, formats a table report, and writes test-report.txt.
 */
public class SelfTestRunner {

    // Standard header line required on CSV exports
    private static final String CSV_HEADER = "severity,rule,source,time,description";
    // Millisecond conversion divisor for System.nanoTime()
    private static final long NANOS_PER_MILLI = 1_000_000L;
    // Number of synthetic entries generated for the performance benchmark
    private static final int BENCHMARK_ENTRY_COUNT = 100_000;
    // Maximum allowed runtime in milliseconds for the 100,000-entry benchmark
    private static final long MAX_BENCHMARK_MS = 5_000L;

    /**
     * Functional interface representing a single test block that may throw any exception.
     */
    @FunctionalInterface
    private interface TestAction {
        void run() throws Exception;
    }

    /**
     * Runs all configured self-tests and returns the aggregated TestReport.
     *
     * @return immutable TestReport containing all test outcomes
     */
    public static TestReport runAll() {
        List<TestResult> results = new ArrayList<TestResult>();

        addDetectionRuleTests(results);
        addParserTests(results);
        addSimulatorAndExportTests(results);
        addLiveAndNotificationTests(results);

        DetectionMetrics metrics = DetectionMetrics.evaluateSimulator();
        long performanceMs = measurePerformanceMs();
        addMetricsTests(results, metrics, performanceMs);

        return new TestReport(results, metrics, performanceMs);
    }

    /**
     * Runs all tests from the command line, prints the report, saves test-report.txt,
     * and exits with code 1 if any test failed.
     */
    public static void main(String[] args) {
        TestReport report = runAll();
        String formattedReport = formatReportText(report);
        System.out.print(formattedReport);

        try {
            writeReportFile(new File("test-report.txt"), formattedReport);
        } catch (IOException ex) {
            System.err.println("Failed to write test-report.txt: " + ex.getMessage());
        }

        if (report.getFailedCount() > 0) {
            System.exit(1);
        }
    }

    /**
     * Formats the full test table and summary text for console display and file saving.
     */
    public static String formatReportText(TestReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("%-6s | %-50s | %-6s | %s%n", "ID", "Test", "Result", "Time"));
        sb.append("-------+----------------------------------------------------+--------+--------\n");
        for (TestResult result : report.getResults()) {
            String status = result.isPassed() ? "PASS" : "FAIL";
            sb.append(String.format("%-6s | %-50s | %-6s | %d ms%n",
                    result.getId(),
                    truncate(result.getName(), 50),
                    status,
                    result.getDurationMs()));
            if (!result.isPassed() && !result.getMessage().isEmpty()) {
                sb.append("       -> ").append(result.getMessage()).append("\n");
            }
        }
        sb.append("------------------------------------------------------------------------------\n");
        sb.append(report.formatSummaryLine()).append("\n");
        if (report.getDetectionMetrics() != null) {
            sb.append(report.getDetectionMetrics().formatMetricsLine()).append("\n");
        }
        sb.append(report.formatPerformanceLine()).append("\n");
        return sb.toString();
    }

    /**
     * Writes the formatted report text to the specified file in UTF-8.
     */
    public static void writeReportFile(File file, String reportText) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8)) {
            writer.write(reportText);
        }
    }

    // Registers detection rule tests L01 through L08
    private static void addDetectionRuleTests(List<TestResult> results) {
        final LogAnalyzer analyzer = new LogAnalyzer();
        final LocalDateTime base = LocalDateTime.of(2026, 11, 30, 10, 0, 0);

        results.add(runTest("L01", "6 successful daytime logins -> 0 alerts", () -> {
            List<LogEntry> entries = new ArrayList<LogEntry>();
            for (int i = 0; i < 6; i++) {
                entries.add(new LogEntry(base.plusMinutes(i * 10L), "alice", "10.0.0.11", true));
            }
            assertEquals(0, analyzer.analyze(entries).size(), "Expected 0 alerts");
        }));

        results.add(runTest("L02", "4 failures in 10s steps -> 0 Brute force alerts", () -> {
            List<LogEntry> entries = buildRepeatedFailures("alice", "10.0.0.11", base, 4, 10);
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Brute force"), "Brute force count");
        }));

        results.add(runTest("L03", "5 failures in 10s steps -> 1 High Brute force", () -> {
            List<LogEntry> entries = buildRepeatedFailures("alice", "10.0.0.11", base, 5, 10);
            List<Alert> alerts = analyzer.analyze(entries);
            assertEquals(1L, countByRule(alerts, "Brute force"), "Brute force count");
            assertEquals(Severity.HIGH, alerts.get(0).getSeverity(), "Severity should be High");
        }));

        results.add(runTest("L04", "5 failures 90s apart -> 0 Brute force alerts", () -> {
            List<LogEntry> entries = buildRepeatedFailures("alice", "10.0.0.11", base, 5, 90);
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Brute force"), "Brute force count");
        }));

        results.add(runTest("L05", "1 IP fails 5 distinct users -> 1 Spray, 0 Brute", () -> {
            List<LogEntry> entries = new ArrayList<LogEntry>();
            for (int i = 1; i <= 5; i++) {
                entries.add(new LogEntry(base.plusSeconds((i - 1) * 20L), "user" + i, "198.51.100.77", false));
            }
            List<Alert> alerts = analyzer.analyze(entries);
            assertEquals(1L, countByRule(alerts, "Password spraying"), "Spray count");
            assertEquals(0L, countByRule(alerts, "Brute force"), "Brute force count");
        }));

        results.add(runTest("L05b", "1 IP fails 4 distinct users -> 0 Spray alerts", () -> {
            List<LogEntry> entries = new ArrayList<LogEntry>();
            for (int i = 1; i <= 4; i++) {
                entries.add(new LogEntry(base.plusSeconds((i - 1) * 20L), "user" + i, "198.51.100.77", false));
            }
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Password spraying"), "Spray count");
        }));

        results.add(runTest("L06a", "Success at 03:12:00 -> 1 Off-hours alert", () -> {
            List<LogEntry> entries = Collections.singletonList(
                    new LogEntry(LocalDateTime.of(2026, 11, 30, 3, 12, 0), "bob", "192.0.2.10", true));
            assertEquals(1L, countByRule(analyzer.analyze(entries), "Off-hours login"), "Off-hours count");
        }));

        results.add(runTest("L06b", "Success at 04:59:59 -> 1 Off-hours alert", () -> {
            List<LogEntry> entries = Collections.singletonList(
                    new LogEntry(LocalDateTime.of(2026, 11, 30, 4, 59, 59), "bob", "192.0.2.10", true));
            assertEquals(1L, countByRule(analyzer.analyze(entries), "Off-hours login"), "Off-hours count");
        }));

        results.add(runTest("L06c", "Success at 05:00:00 -> 0 Off-hours alerts", () -> {
            List<LogEntry> entries = Collections.singletonList(
                    new LogEntry(LocalDateTime.of(2026, 11, 30, 5, 0, 0), "bob", "192.0.2.10", true));
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Off-hours login"), "Off-hours count");
        }));

        results.add(runTest("L06d", "Failure at 03:00:00 -> 0 Off-hours alerts", () -> {
            List<LogEntry> entries = Collections.singletonList(
                    new LogEntry(LocalDateTime.of(2026, 11, 30, 3, 0, 0), "bob", "192.0.2.10", false));
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Off-hours login"), "Off-hours count");
        }));

        results.add(runTest("L07", "5 failures 2m apart + success -> 1 Compromise", () -> {
            List<LogEntry> entries = buildRepeatedFailures("admin", "203.0.113.45", base, 5, 120);
            entries.add(new LogEntry(base.plusMinutes(12), "admin", "203.0.113.45", true));
            List<Alert> alerts = analyzer.analyze(entries);
            assertEquals(1L, countByRule(alerts, "Possible compromised account"), "Compromise count");
            assertEquals(Severity.CRITICAL, alerts.get(0).getSeverity(), "Compromise severity");
            assertEquals(0L, countByRule(alerts, "Brute force"), "Brute force count");
        }));

        results.add(runTest("L07b", "4 failures 2m apart + success -> 0 Compromise", () -> {
            List<LogEntry> entries = buildRepeatedFailures("admin", "203.0.113.45", base, 4, 120);
            entries.add(new LogEntry(base.plusMinutes(10), "admin", "203.0.113.45", true));
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Possible compromised account"),
                    "Compromise count");
        }));

        results.add(runTest("L08", "3 fails, success, 3 fails, success -> 0 Compromise", () -> {
            List<LogEntry> entries = new ArrayList<LogEntry>();
            entries.addAll(buildRepeatedFailures("admin", "203.0.113.45", base, 3, 120));
            entries.add(new LogEntry(base.plusMinutes(7), "admin", "203.0.113.45", true));
            entries.addAll(buildRepeatedFailures("admin", "203.0.113.45", base.plusMinutes(10), 3, 120));
            entries.add(new LogEntry(base.plusMinutes(17), "admin", "203.0.113.45", true));
            assertEquals(0L, countByRule(analyzer.analyze(entries), "Possible compromised account"),
                    "Compromise count");
        }));
    }

    // Registers parser tests P01 through P08
    private static void addParserTests(List<TestResult> results) {
        final LogParser parser = new LogParser();
        final String header = "timestamp,username,ip,result";

        results.add(runTest("P01", "Line with 3 fields throws Line 2 error", () -> {
            assertParserError(parser, Arrays.asList(header, "2026-11-30 10:00:00,alice,10.0.0.5"),
                    "Line 2", "3 fields");
        }));

        results.add(runTest("P02", "Bad timestamp format throws Line 2 error", () -> {
            assertParserError(parser, Arrays.asList(header, "30-11-2026 10:00:00,alice,10.0.0.5,SUCCESS"),
                    "Line 2", "timestamp");
        }));

        results.add(runTest("P03", "Empty username throws Line 2 error", () -> {
            assertParserError(parser, Arrays.asList(header, "2026-11-30 10:00:00,,10.0.0.5,SUCCESS"),
                    "Line 2", "username");
        }));

        results.add(runTest("P04", "Out-of-range IP 999.0.0.5 throws Line 2 error", () -> {
            assertParserError(parser, Arrays.asList(header, "2026-11-30 10:00:00,alice,999.0.0.5,SUCCESS"),
                    "Line 2", "IP");
        }));

        results.add(runTest("P05", "Incomplete IP 10.0.0 throws Line 2 error", () -> {
            assertParserError(parser, Arrays.asList(header, "2026-11-30 10:00:00,alice,10.0.0,SUCCESS"),
                    "Line 2", "IP");
        }));

        results.add(runTest("P06", "Invalid result MAYBE throws Line 2 error", () -> {
            assertParserError(parser, Arrays.asList(header, "2026-11-30 10:00:00,alice,10.0.0.5,MAYBE"),
                    "Line 2", "result");
        }));

        results.add(runTest("P07", "Empty, header-only, BOM+blank+valid line", () -> {
            assertEquals(0, parser.parse(Collections.<String>emptyList()).size(), "Empty list");
            assertEquals(0, parser.parse(Collections.singletonList(header)).size(), "Header only");
            List<LogEntry> bomParsed = parser.parse(Arrays.asList(
                    "\uFEFF" + header,
                    "",
                    "2026-11-30 10:00:00,alice,10.0.0.5,SUCCESS"));
            assertEquals(1, bomParsed.size(), "BOM + blank + valid line");
        }));

        results.add(runTest("P08", "fail and FAILED parse as failed logins", () -> {
            List<LogEntry> parsed = parser.parse(Arrays.asList(
                    header,
                    "2026-11-30 10:00:00,alice,10.0.0.5,fail",
                    "2026-11-30 10:01:00,bob,10.0.0.6,FAILED"));
            assertEquals(2, parsed.size(), "Parsed count");
            assertTrue(!parsed.get(0).isSuccess(), "lowercase fail should be false");
            assertTrue(!parsed.get(1).isSuccess(), "FAILED should be false");
        }));
    }

    // Registers simulator, analyzer, and export tests S01 through S08
    private static void addSimulatorAndExportTests(List<TestResult> results) {
        final LogSimulator simulator = new LogSimulator();
        final LogAnalyzer analyzer = new LogAnalyzer();

        results.add(runTest("S01", "Simulator generates 80 entries and 5 expected alerts", () -> {
            List<LogEntry> entries = simulator.generate();
            List<Alert> alerts = analyzer.analyze(entries);
            assertEquals(80, entries.size(), "Entry count");
            assertEquals(5, alerts.size(), "Alert count");
            assertEquals(1L, countByRule(alerts, "Brute force"), "Brute force count");
            assertEquals(1L, countByRule(alerts, "Password spraying"), "Password spraying count");
            assertEquals(2L, countByRule(alerts, "Off-hours login"), "Off-hours count");
            assertEquals(1L, countByRule(alerts, "Possible compromised account"), "Compromise count");
        }));

        results.add(runTest("S02", "First alert of S01 is Critical Compromise", () -> {
            List<Alert> alerts = analyzer.analyze(simulator.generate());
            assertEquals(Severity.CRITICAL, alerts.get(0).getSeverity(), "First alert severity");
            assertEquals("Possible compromised account", alerts.get(0).getRuleName(), "First alert rule");
        }));

        results.add(runTest("S03", "Repeated generate() calls are deterministic", () -> {
            List<LogEntry> firstEntries = simulator.generate();
            List<LogEntry> secondEntries = simulator.generate();
            assertEquals(firstEntries.size(), secondEntries.size(), "Entry counts match");

            List<Alert> firstAlerts = analyzer.analyze(firstEntries);
            List<Alert> secondAlerts = analyzer.analyze(secondEntries);
            assertEquals(firstAlerts.size(), secondAlerts.size(), "Alert counts match");
            for (int i = 0; i < firstAlerts.size(); i++) {
                assertEquals(firstAlerts.get(i).getIdentityKey(), secondAlerts.get(i).getIdentityKey(),
                        "Alert key mismatch at index " + i);
            }
        }));

        results.add(runTest("S04", "Severity filtering returns 3 (HIGH+) and 1 (CRITICAL)", () -> {
            List<LogEntry> entries = simulator.generate();
            assertEquals(3, analyzer.analyze(entries, Severity.HIGH).size(), "High and above count");
            assertEquals(1, analyzer.analyze(entries, Severity.CRITICAL).size(), "Critical only count");
        }));

        results.add(runTest("S05", "Summary counts match 80/23/8/6/5", () -> {
            List<LogEntry> entries = simulator.generate();
            List<Alert> alerts = analyzer.analyze(entries);
            LogSummary summary = analyzer.summarize(entries, alerts);
            assertEquals(80, summary.getTotalEntries(), "Total entries");
            assertEquals(23L, summary.getFailedLogins(), "Failed logins");
            assertEquals(8L, summary.getDistinctIps(), "Distinct IPs");
            assertEquals(6L, summary.getDistinctUsers(), "Distinct users");
            assertEquals(5, summary.getTotalAlerts(), "Total alerts");
        }));

        results.add(runTest("S06", "Hourly failures map has 24 keys; h2=12, h14=6", () -> {
            List<LogEntry> entries = simulator.generate();
            List<Alert> alerts = analyzer.analyze(entries);
            Map<Integer, Long> hourly = analyzer.summarize(entries, alerts).getFailuresPerHour();
            assertEquals(24, hourly.size(), "24 hour keys");
            assertEquals(12L, hourly.get(2), "Hour 2 failures");
            assertEquals(6L, hourly.get(14), "Hour 14 failures");
        }));

        results.add(runTest("S07", "CSV export writes header+5 rows and doubles quotes", () -> {
            List<Alert> alerts = analyzer.analyze(simulator.generate());
            AlertExporter exporter = new AlertExporter();

            File tempFile = Files.createTempFile("logsentinel-export-", ".csv").toFile();
            tempFile.deleteOnExit();
            exporter.save(tempFile, CSV_HEADER, alerts);

            List<String> lines = Files.readAllLines(tempFile.toPath(), StandardCharsets.UTF_8);
            assertEquals(6, lines.size(), "Header + 5 alert rows");
            assertEquals(CSV_HEADER, lines.get(0), "CSV header line");

            // Also verify embedded double quotes are doubled according to RFC 4180
            File quoteFile = Files.createTempFile("logsentinel-quote-", ".csv").toFile();
            quoteFile.deleteOnExit();
            Alert quotedAlert = new Alert(
                    Severity.HIGH,
                    "Brute force",
                    "203.0.113.45",
                    "User \"admin\" failed",
                    "Block IP",
                    LocalDateTime.of(2026, 11, 30, 12, 0, 0));
            exporter.save(quoteFile, CSV_HEADER, Collections.singletonList(quotedAlert));
            List<String> quoteLines = Files.readAllLines(quoteFile.toPath(), StandardCharsets.UTF_8);
            assertTrue(quoteLines.get(1).contains("\"User \"\"admin\"\" failed\""),
                    "Embedded quotes should be doubled");
        }));

        results.add(runTest("S08", "sample_log.csv yields 1 Critical, 1 Brute force, 1 Medium", () -> {
            LogParser parser = new LogParser();
            List<LogEntry> entries = parser.parse(new File("sample_log.csv"));
            List<Alert> alerts = analyzer.analyze(entries);
            assertEquals(3, alerts.size(), "Total sample_log alerts");
            assertEquals(Severity.CRITICAL, alerts.get(0).getSeverity(), "First alert Critical");
            assertEquals(Severity.HIGH, alerts.get(1).getSeverity(), "Second alert High");
            assertEquals("Brute force", alerts.get(1).getRuleName(), "Second alert Brute force");
            assertEquals(Severity.MEDIUM, alerts.get(2).getSeverity(), "Third alert Medium");
        }));
    }

    // Registers live demo account, hashing, notification, and store tests V01 through V09
    private static void addLiveAndNotificationTests(List<TestResult> results) {
        final DemoAccountService accountService = new DemoAccountService();
        final LogAnalyzer analyzer = new LogAnalyzer();

        results.add(runTest("V01", "DemoAccountService accepts admin / demo123", () -> {
            assertTrue(accountService.authenticate("admin", "demo123"), "Valid admin login");
        }));

        results.add(runTest("V02", "DemoAccountService rejects wrong password for admin", () -> {
            assertTrue(!accountService.authenticate("admin", "wrongpass"), "Wrong password should fail");
        }));

        results.add(runTest("V03", "Unknown user mallory fails same as wrong password", () -> {
            boolean wrongPass = accountService.authenticate("admin", "wrongpass");
            boolean unknownUser = accountService.authenticate("mallory", "demo123");
            assertEquals(wrongPass, unknownUser, "Unknown user must fail identically");
        }));

        results.add(runTest("V04", "Empty username is rejected and not recorded in store", () -> {
            LiveLogStore store = new LiveLogStore();
            boolean ok = accountService.attemptLogin("   ", "demo123", "192.168.1.50", store);
            assertTrue(!ok, "Empty username must fail");
            assertEquals(0, store.size(), "Nothing should be added to store");
        }));

        results.add(runTest("V05", "HashUtils.sha256(\"abc\") matches standard SHA-256 vector", () -> {
            assertEquals(
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    HashUtils.sha256("abc"),
                    "SHA-256 digest of abc");
        }));

        results.add(runTest("V06", "7 failures 1s apart notify counts: 0,0,0,0,1,0,0", () -> {
            LiveLogStore store = new LiveLogStore();
            NotificationTracker tracker = new NotificationTracker();
            LocalDateTime start = LocalDateTime.of(2026, 11, 30, 14, 0, 0);
            int[] expectedCounts = {0, 0, 0, 0, 1, 0, 0};

            for (int i = 0; i < 7; i++) {
                store.add(new LogEntry(start.plusSeconds(i), "admin", "203.0.113.45", false));
                List<Alert> newAlerts = tracker.findNew(analyzer.analyze(store.snapshot()));
                assertEquals(expectedCounts[i], newAlerts.size(), "Step " + (i + 1) + " new alert count");
            }
        }));

        results.add(runTest("V07", "Success 3s after V06 produces 1 Critical Compromise alert", () -> {
            LiveLogStore store = new LiveLogStore();
            NotificationTracker tracker = new NotificationTracker();
            LocalDateTime start = LocalDateTime.of(2026, 11, 30, 14, 0, 0);
            for (int i = 0; i < 7; i++) {
                store.add(new LogEntry(start.plusSeconds(i), "admin", "203.0.113.45", false));
                tracker.findNew(analyzer.analyze(store.snapshot()));
            }
            store.add(new LogEntry(start.plusSeconds(9), "admin", "203.0.113.45", true));
            List<Alert> newAlerts = tracker.findNew(analyzer.analyze(store.snapshot()));
            assertEquals(1, newAlerts.size(), "Expected exactly 1 new alert after compromise");
            assertEquals(Severity.CRITICAL, newAlerts.get(0).getSeverity(), "Severity should be Critical");
            assertEquals("Possible compromised account", newAlerts.get(0).getRuleName(), "Rule should be Compromise");
        }));

        results.add(runTest("V08", "markAllSeen suppresses duplicates on next findNew", () -> {
            LogSimulator simulator = new LogSimulator();
            List<Alert> alerts = analyzer.analyze(simulator.generate());
            NotificationTracker tracker = new NotificationTracker();
            tracker.markAllSeen(alerts);
            assertEquals(0, tracker.findNew(alerts).size(), "No new alerts after markAllSeen");
        }));

        results.add(runTest("V09", "LiveLogStore snapshot copy and listener count checks", () -> {
            LiveLogStore store = new LiveLogStore();
            final int[] listenerCalls = {0};
            store.addChangeListener(() -> listenerCalls[0]++);

            LocalDateTime now = LocalDateTime.of(2026, 11, 30, 12, 0, 0);
            store.add(new LogEntry(now, "alice", "10.0.0.11", true));
            assertEquals(1, store.size(), "Size after add");
            assertEquals(1, listenerCalls[0], "Listener called once on add");

            List<LogEntry> copy = store.snapshot();
            copy.clear();
            assertEquals(1, store.size(), "Mutating snapshot must not change store");

            store.replaceAll(Arrays.asList(
                    new LogEntry(now, "bob", "10.0.0.12", true),
                    new LogEntry(now.plusSeconds(5), "carol", "10.0.0.13", false)));
            assertEquals(2, store.size(), "Size after replaceAll");
            assertEquals(2, listenerCalls[0], "Listener called once on replaceAll");

            store.clear();
            assertEquals(0, store.size(), "Size after clear");
            assertEquals(3, listenerCalls[0], "Listener called once on clear");
        }));
    }

    // Registers detection metrics and benchmark tests M01 through M04
    private static void addMetricsTests(
            List<TestResult> results,
            final DetectionMetrics metrics,
            final long performanceMs) {
        final LogSimulator simulator = new LogSimulator();
        final LogAnalyzer analyzer = new LogAnalyzer();

        results.add(runTest("M01", "DetectionMetrics on generate(): TP=5, FP=0, FN=0, F1=1.0", () -> {
            assertEquals(5, metrics.getTruePositives(), "TP");
            assertEquals(0, metrics.getFalsePositives(), "FP");
            assertEquals(0, metrics.getFalseNegatives(), "FN");
            assertEquals(1.0, metrics.getPrecision(), "Precision");
            assertEquals(1.0, metrics.getRecall(), "Recall");
            assertEquals(1.0, metrics.getF1(), "F1");
        }));

        results.add(runTest("M02", "Benign near-miss log produces 0 alerts", () -> {
            assertEquals(0, analyzer.analyze(simulator.generateBenign()).size(), "Benign alert count");
            assertEquals(0, metrics.getBenignFalseAlarms(), "Benign false alarms");
        }));

        results.add(runTest("M03", "DetectionMetrics edge cases avoid division by zero", () -> {
            DetectionMetrics emptyCase = DetectionMetrics.compute(
                    Collections.<String>emptySet(),
                    Collections.<String>emptySet(),
                    0);
            assertEquals(1.0, emptyCase.getPrecision(), "Empty precision");
            assertEquals(1.0, emptyCase.getRecall(), "Empty recall");

            DetectionMetrics missedCase = DetectionMetrics.compute(
                    Collections.singleton("Brute force|10.0.0.1"),
                    Collections.<String>emptySet(),
                    0);
            assertEquals(0.0, missedCase.getRecall(), "Missed recall");
            assertEquals(0.0, missedCase.getF1(), "Missed F1");
        }));

        results.add(runTest("M04", "100,000-entry analysis finishes in under 5000 ms", () -> {
            assertTrue(performanceMs < MAX_BENCHMARK_MS,
                    "Took " + performanceMs + " ms (limit " + MAX_BENCHMARK_MS + " ms)");
        }));
    }

    // Generates 100,000 entries with seed 1, warms up once, and times one full analysis run
    private static long measurePerformanceMs() {
        Random random = new Random(1L);
        LocalDateTime midnight = LocalDate.now().atStartOfDay();
        List<LogEntry> entries = new ArrayList<LogEntry>(BENCHMARK_ENTRY_COUNT);

        for (int i = 0; i < BENCHMARK_ENTRY_COUNT; i++) {
            LocalDateTime time = midnight.plusSeconds(random.nextInt(86400));
            String user = "user" + random.nextInt(500);
            String ip = "10." + random.nextInt(8) + "." + random.nextInt(50) + "." + random.nextInt(50);
            boolean success = !(random.nextInt(100) < 5);
            entries.add(new LogEntry(time, user, ip, success));
        }

        LogAnalyzer analyzer = new LogAnalyzer();
        // Warm up JIT before measuring
        analyzer.analyze(entries);

        long startNanos = System.nanoTime();
        analyzer.analyze(entries);
        return (System.nanoTime() - startNanos) / NANOS_PER_MILLI;
    }

    // Executes one test safely, timing it and capturing any AssertionError or Exception
    private static TestResult runTest(String id, String name, TestAction action) {
        long startNanos = System.nanoTime();
        try {
            action.run();
            long elapsedMs = (System.nanoTime() - startNanos) / NANOS_PER_MILLI;
            return new TestResult(id, name, true, "", elapsedMs);
        } catch (Throwable ex) {
            long elapsedMs = (System.nanoTime() - startNanos) / NANOS_PER_MILLI;
            String msg = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
            return new TestResult(id, name, false, msg, elapsedMs);
        }
    }

    // Helper to create N consecutive failed logins spaced by intervalSeconds
    private static List<LogEntry> buildRepeatedFailures(
            String user,
            String ip,
            LocalDateTime start,
            int count,
            long intervalSeconds) {
        List<LogEntry> entries = new ArrayList<LogEntry>();
        for (int i = 0; i < count; i++) {
            entries.add(new LogEntry(start.plusSeconds(i * intervalSeconds), user, ip, false));
        }
        return entries;
    }

    // Counts alerts matching a specific rule name using a Java stream
    private static long countByRule(List<Alert> alerts, String ruleName) {
        return alerts.stream()
                .filter(alert -> ruleName.equals(alert.getRuleName()))
                .count();
    }

    // Asserts that parsing invalid lines throws InvalidLogFormatException with expected text
    private static void assertParserError(
            LogParser parser,
            List<String> lines,
            String expectedPrefix,
            String expectedTerm) throws Exception {
        try {
            parser.parse(lines);
            throw new AssertionError("Expected InvalidLogFormatException for: " + lines);
        } catch (InvalidLogFormatException ex) {
            String msg = ex.getMessage();
            assertTrue(msg.startsWith(expectedPrefix),
                    "Expected message starting with '" + expectedPrefix + "' but got: " + msg);
            assertTrue(msg.toLowerCase().contains(expectedTerm.toLowerCase()),
                    "Expected message mentioning '" + expectedTerm + "' but got: " + msg);
        }
    }

    // Simple equality assertion helper that throws AssertionError with expected/actual details
    private static void assertEquals(Object expected, Object actual, String message) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(message + " (expected: " + expected + ", actual: " + actual + ")");
        }
    }

    // Simple boolean assertion helper
    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    // Truncates long test names cleanly for fixed-width console table columns
    private static String truncate(String text, int maxLen) {
        if (text.length() <= maxLen) {
            return text;
        }
        return text.substring(0, maxLen - 3) + "...";
    }
}
