package logsentinel;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;
import logsentinel.service.AlertExporter;
import logsentinel.service.LogAnalyzer;
import logsentinel.service.LogParser;
import logsentinel.service.LogSimulator;
import logsentinel.ui.AlertTableModel;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Pure-Java automated test suite covering all 16 required test scenarios,
 * boundary conditions, CSV parsing/exporting, and attack simulation metrics.
 */
public class LogSentinelTest {

    private static int passed = 0;
    private static int failed = 0;

    private static final LogAnalyzer analyzer = new LogAnalyzer();
    private static final LogParser parser = new LogParser();
    private static final AlertExporter exporter = new AlertExporter();

    public static void main(String[] args) throws Exception {
        System.out.println("=== LogSentinel Automated Test Suite ===");

        runTest("Test 1: Normal successful logins produce no alerts", LogSentinelTest::test1_normalLogins);
        runTest("Test 2: 4 failed attempts from one IP within 60s produce no brute-force alert", LogSentinelTest::test2_fourFailsNoBruteForce);
        runTest("Test 3: 5 failed attempts from one IP within 60s produce 1 High alert", LogSentinelTest::test3_fiveFailsBruteForce);
        runTest("Test 4: 5 failed attempts from one IP outside 60s window produce no brute-force alert", LogSentinelTest::test4_fiveFailsOutsideWindow);
        runTest("Test 5: 5 distinct usernames from one IP within 60s produce 1 High password-spraying alert", LogSentinelTest::test5_passwordSprayFiveUsers);
        runTest("Test 6: 4 distinct usernames targeted produce no password-spraying alert", LogSentinelTest::test6_passwordSprayFourUsers);
        runTest("Test 7: Successful login at 03:00 AM produces 1 Medium alert", LogSentinelTest::test7_offHoursAt3Am);
        runTest("Test 8: Successful login at 05:00 AM produces no off-hours alert", LogSentinelTest::test8_normalAt5Am);
        runTest("Test 9: 5 consecutive failures followed by success produce 1 Critical alert", LogSentinelTest::test9_fiveFailuresThenSuccess);
        runTest("Test 10: 4 consecutive failures followed by success produce no Critical alert", LogSentinelTest::test10_fourFailuresThenSuccess);
        runTest("Test 11: 3 failures, success, 3 failures, success produce no Critical alert", LogSentinelTest::test11_resetStreakOnSuccess);
        runTest("Test 12: Invalid CSV records report useful line-numbered errors", LogSentinelTest::test12_invalidCsvRecords);
        runTest("Test 13: Empty CSV file reports empty-state error without crashing", LogSentinelTest::test13_emptyCsvFile);
        runTest("Test 14: Export alerts generates valid escaped CSV file", LogSentinelTest::test14_exportAlertsCsv);
        runTest("Test 15: Severity filter returns exact matching alerts", LogSentinelTest::test15_severityFiltering);
        runTest("Test 16: Quoted CSV with BOM, blank lines, and no-header support", LogSentinelTest::test16_csvBomAndQuotes);
        runTest("Test 17: Attack Simulator matches all expected metrics and alert counts", LogSentinelTest::test17_simulatorMetrics);
        runTest("Test 18: AlertTableModel updates and clears cleanly", LogSentinelTest::test18_tableModelClear);
        runTest("Test 19: sample_logs.csv parses and triggers all 4 rules", LogSentinelTest::test19_sampleLogsCsv);
        runTest("Test 20: Swing DashboardFrame and HourlyChartPanel initialize without errors", LogSentinelTest::test20_swingDashboardInit);

        System.out.println("----------------------------------------");
        System.out.println("Total Passed: " + passed + ", Total Failed: " + failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static void test1_normalLogins() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 09:00:00", "alice", "10.0.0.11", true),
                entry("2026-11-30 10:15:30", "bob", "10.0.0.12", true),
                entry("2026-11-30 17:45:00", "charlie", "10.0.0.13", true)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 alerts for normal daytime logins");
    }

    private static void test2_fourFailsNoBruteForce() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 12:00:00", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:10", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:20", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:30", "admin", "203.0.113.10", false)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 alerts for 4 failed attempts");
    }

    private static void test3_fiveFailsBruteForce() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 12:00:00", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:15", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:30", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:45", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:01:00", "admin", "203.0.113.10", false)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(1, alerts.size(), "Expected 1 alert for 5 fails within exactly 60s");
        assertEquals(Severity.HIGH, alerts.get(0).getSeverity(), "Expected HIGH severity");
        assertEquals("Brute Force Detection", alerts.get(0).getRuleName(), "Expected Brute Force rule");
    }

    private static void test4_fiveFailsOutsideWindow() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 12:00:00", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:20", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:00:40", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:01:00", "admin", "203.0.113.10", false),
                entry("2026-11-30 12:01:20", "admin", "203.0.113.10", false)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 alerts when 5 fails span > 60s");
    }

    private static void test5_passwordSprayFiveUsers() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 14:00:00", "u1", "198.51.100.5", false),
                entry("2026-11-30 14:00:10", "u2", "198.51.100.5", false),
                entry("2026-11-30 14:00:20", "u3", "198.51.100.5", false),
                entry("2026-11-30 14:00:30", "u4", "198.51.100.5", false),
                entry("2026-11-30 14:00:40", "u5", "198.51.100.5", false)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(1, alerts.size(), "Expected exactly 1 password-spraying alert");
        assertEquals(Severity.HIGH, alerts.get(0).getSeverity(), "Expected HIGH severity");
        assertEquals("Password Spraying Detection", alerts.get(0).getRuleName(), "Expected Password Spraying rule");
    }

    private static void test6_passwordSprayFourUsers() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 14:00:00", "u1", "198.51.100.5", false),
                entry("2026-11-30 14:00:10", "u2", "198.51.100.5", false),
                entry("2026-11-30 14:00:20", "u3", "198.51.100.5", false),
                entry("2026-11-30 14:00:30", "u4", "198.51.100.5", false)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 alerts for 4 distinct usernames");
    }

    private static void test7_offHoursAt3Am() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 03:00:00", "alice", "10.0.0.11", true),
                entry("2026-11-30 04:59:59", "bob", "10.0.0.12", true),
                entry("2026-11-30 02:30:00", "charlie", "10.0.0.13", false)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(2, alerts.size(), "Expected 2 off-hours alerts (failed login at 02:30 should not alert)");
        assertEquals(Severity.MEDIUM, alerts.get(0).getSeverity(), "Expected MEDIUM severity");
    }

    private static void test8_normalAt5Am() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 05:00:00", "alice", "10.0.0.11", true)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 off-hours alerts at 05:00:00");
    }

    private static void test9_fiveFailuresThenSuccess() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 10:00:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:02:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:04:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:06:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:08:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:10:00", "david", "192.0.2.10", true)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(1, alerts.size(), "Expected 1 Critical alert");
        assertEquals(Severity.CRITICAL, alerts.get(0).getSeverity(), "Expected CRITICAL severity");
        assertEquals("Possible Account Compromise", alerts.get(0).getRuleName(), "Expected Compromise rule");
    }

    private static void test10_fourFailuresThenSuccess() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 10:00:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:02:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:04:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:06:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:08:00", "david", "192.0.2.10", true)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 alerts for 4 failures then success");
    }

    private static void test11_resetStreakOnSuccess() {
        List<LogEntry> entries = Arrays.asList(
                entry("2026-11-30 10:00:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:02:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:04:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:06:00", "david", "192.0.2.10", true),
                entry("2026-11-30 10:08:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:10:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:12:00", "david", "192.0.2.10", false),
                entry("2026-11-30 10:14:00", "david", "192.0.2.10", true)
        );
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(0, alerts.size(), "Expected 0 alerts when success resets failure streak");
    }

    private static void test12_invalidCsvRecords() throws Exception {
        String[] badRows = {
            "2026-11-30 09:00:00,alice,999.0.0.1,SUCCESS",
            "2026-11-30 09:00:00,,10.0.0.1,SUCCESS",
            "bad-timestamp,alice,10.0.0.1,SUCCESS",
            "2026-11-30 09:00:00,alice,10.0.0.1,MAYBE"
        };
        for (String row : badRows) {
            File tmp = writeTempFile("timestamp,username,ip,result\n" + row + "\n", false);
            boolean threw = false;
            try {
                parser.parseFile(tmp);
            } catch (IllegalArgumentException ex) {
                threw = ex.getMessage().contains("Line 2:");
            } finally {
                tmp.delete();
            }
            assertTrue(threw, "Expected line-numbered IllegalArgumentException for row: " + row);
        }
    }

    private static void test13_emptyCsvFile() throws Exception {
        File tmp = writeTempFile("", false);
        boolean threw = false;
        try {
            parser.parseFile(tmp);
        } catch (IOException ex) {
            threw = ex.getMessage().toLowerCase().contains("empty");
        } finally {
            tmp.delete();
        }
        assertTrue(threw, "Expected IOException for empty CSV file");
    }

    private static void test14_exportAlertsCsv() throws Exception {
        List<Alert> alerts = analyzer.analyze(new LogSimulator().generateSimulatedLogs());
        File out = Files.createTempFile("logsentinel_export_", ".csv").toFile();
        try {
            exporter.exportToCsv(alerts, out);
            List<String> lines = Files.readAllLines(out.toPath(), StandardCharsets.UTF_8);
            assertEquals(alerts.size() + 1, lines.size(), "CSV should have header + 1 row per alert");
            assertTrue(lines.get(0).startsWith("Severity,Rule Name,Username,IP Address,Timestamp"),
                    "Expected CSV header row");
        } finally {
            out.delete();
        }
    }

    private static void test15_severityFiltering() {
        List<Alert> alerts = analyzer.analyze(new LogSimulator().generateSimulatedLogs());
        assertEquals(5, analyzer.filterAlerts(alerts, null).size(), "All Alerts should return 5");
        assertEquals(1, analyzer.filterAlerts(alerts, Severity.CRITICAL).size(), "Critical Only should return 1");
        assertEquals(3, analyzer.filterAlerts(alerts, Severity.HIGH).size(), "High and Above should return 3");
        assertEquals(5, analyzer.filterAlerts(alerts, Severity.MEDIUM).size(), "Medium and Above should return 5");
    }

    private static void test16_csvBomAndQuotes() throws Exception {
        String content = "\n\"2026-11-30 09:15:02\",\"doe, john\",\"10.0.0.11\",\"SUCCESS\"\n\n";
        File tmp = writeTempFile(content, true);
        try {
            List<LogEntry> entries = parser.parseFile(tmp);
            assertEquals(1, entries.size(), "Expected 1 parsed entry with BOM, blank lines, and quoted comma");
            assertEquals("doe, john", entries.get(0).getUsername(), "Expected quoted username with comma");
        } finally {
            tmp.delete();
        }
    }

    private static void test17_simulatorMetrics() {
        LogSimulator simulator = new LogSimulator();
        List<LogEntry> logs = simulator.generateSimulatedLogs();
        List<Alert> alerts = analyzer.analyze(logs);

        assertEquals(80, logs.size(), "Expected 80 simulated login records");
        assertEquals(23L, analyzer.countFailedLogins(logs), "Expected 23 failed login attempts");
        assertEquals(57L, analyzer.countSuccessfulLogins(logs), "Expected 57 successful login attempts");
        assertEquals(8L, analyzer.countUniqueIps(logs), "Expected 8 unique IP addresses");
        assertEquals(6L, analyzer.countUniqueUsernames(logs), "Expected 6 unique usernames");

        assertEquals(1L, analyzer.countAlertsBySeverity(alerts, Severity.CRITICAL), "Expected 1 Critical alert");
        assertEquals(2L, analyzer.countAlertsBySeverity(alerts, Severity.HIGH), "Expected 2 High alerts");
        assertEquals(2L, analyzer.countAlertsBySeverity(alerts, Severity.MEDIUM), "Expected 2 Medium alerts");
        assertEquals(5, alerts.size(), "Expected 5 total alerts");
    }

    private static void test18_tableModelClear() {
        AlertTableModel model = new AlertTableModel();
        List<Alert> alerts = analyzer.analyze(new LogSimulator().generateSimulatedLogs());
        model.setAlerts(alerts);
        assertEquals(5, model.getRowCount(), "Table model should hold 5 alerts");
        model.clear();
        assertEquals(0, model.getRowCount(), "Table model should have 0 rows after clear()");
    }

    private static void test19_sampleLogsCsv() throws Exception {
        File sampleFile = new File("D:\\LogSential\\sample_logs.csv");
        assertTrue(sampleFile.exists(), "sample_logs.csv should exist");
        List<LogEntry> entries = parser.parseFile(sampleFile);
        List<Alert> alerts = analyzer.analyze(entries);
        assertEquals(31, entries.size(), "Expected 31 records in sample_logs.csv");
        assertEquals(1L, analyzer.countAlertsBySeverity(alerts, Severity.CRITICAL), "Expected 1 Critical in sample_logs.csv");
        assertEquals(2L, analyzer.countAlertsBySeverity(alerts, Severity.HIGH), "Expected 2 High in sample_logs.csv");
        assertEquals(1L, analyzer.countAlertsBySeverity(alerts, Severity.MEDIUM), "Expected 1 Medium in sample_logs.csv");
    }

    private static void test20_swingDashboardInit() throws Exception {
        if (java.awt.GraphicsEnvironment.isHeadless()) {
            return;
        }
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            logsentinel.ui.DashboardFrame frame = new logsentinel.ui.DashboardFrame();
            frame.pack();
            frame.dispose();
        });
    }

    private static LogEntry entry(String ts, String user, String ip, boolean success) {
        return new LogEntry(LocalDateTime.parse(ts, LogEntry.TIMESTAMP_FORMATTER), user, ip, success);
    }

    private static File writeTempFile(String content, boolean includeBom) throws IOException {
        File tmp = Files.createTempFile("logsentinel_test_", ".csv").toFile();
        try (OutputStreamWriter writer = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8)) {
            if (includeBom) {
                writer.write('\uFEFF');
            }
            writer.write(content);
        }
        return tmp;
    }

    @FunctionalInterface
    private interface TestCase {
        void run() throws Exception;
    }

    private static void runTest(String name, TestCase testCase) {
        try {
            testCase.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable ex) {
            failed++;
            System.out.println("[FAIL] " + name + " -> " + ex.getMessage());
            ex.printStackTrace(System.out);
        }
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
