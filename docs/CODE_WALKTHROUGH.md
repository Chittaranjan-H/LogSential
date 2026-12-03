# LogSentinel — Code Walkthrough & Viva Guide

## 1. File Inventory

| File | One-Sentence Purpose | Key Methods |
|---|---|---|
| `src/logsentinel/Main.java` | Launches the Swing dashboard on the Event Dispatch Thread with the system look and feel. | `main` |
| `src/logsentinel/util/CsvUtils.java` | Formats CSV cell strings safely by wrapping values in quotes and doubling inner quotes. | `quote` |
| `src/logsentinel/util/TimeUtils.java` | Parses and formats timestamps using the shared `yyyy-MM-dd HH:mm:ss` pattern. | `parse`, `format` |
| `src/logsentinel/util/HashUtils.java` | Computes lowercase SHA-256 hex digests for demo password comparison. | `sha256`, `toHex` |
| `src/logsentinel/model/Severity.java` | Enum defining alert severities (`MEDIUM`, `HIGH`, `CRITICAL`) and threshold comparison. | `getLabel`, `isAtLeast` |
| `src/logsentinel/model/Exportable.java` | Interface implemented by objects that can serialize themselves into one CSV row. | `toCsvLine` |
| `src/logsentinel/model/Detector.java` | Interface implemented by all intrusion detection rules. | `evaluate` |
| `src/logsentinel/model/LogEntry.java` | Immutable data model for one login attempt (`timestamp`, `username`, `ip`, `success`). | `getTimestamp`, `getUsername`, `getIp`, `isSuccess` |
| `src/logsentinel/model/Alert.java` | Immutable alert model implementing `Exportable` and providing a stable deduplication key. | `getIdentityKey`, `toCsvLine` |
| `src/logsentinel/model/AlertRule.java` | Abstract base class implementing `Detector` and storing shared rule metadata. | `createAlert` |
| `src/logsentinel/model/BruteForceRule.java` | Flags one IP causing 5 or more failed logins within an inclusive 60-second window. | `evaluate`, `countWithinWindow` |
| `src/logsentinel/model/PasswordSprayRule.java` | Flags one IP failing against 5 or more distinct usernames across any time span. | `evaluate` |
| `src/logsentinel/model/OffHoursRule.java` | Flags successful logins occurring during hours 0 through 4 (`00:00:00`–`04:59:59`). | `evaluate`, `isOffHours` |
| `src/logsentinel/model/CompromiseRule.java` | Flags a successful login following 5 or more consecutive failures for the same username. | `evaluate` |
| `src/logsentinel/model/LogSummary.java` | Immutable summary metrics and 24-hour failed-login map for the dashboard and chart. | `getTotalEntries`, `getFailedLogins`, `getFailuresPerHour` |
| `src/logsentinel/service/InvalidLogFormatException.java` | Checked exception thrown by `LogParser` with `Line N:` error messages. | `InvalidLogFormatException` |
| `src/logsentinel/service/LogParser.java` | Parses CSV files or line lists into `LogEntry` objects while validating every field. | `parse`, `parseLine`, `isValidIpv4` |
| `src/logsentinel/service/LogAnalyzer.java` | Runs all `AlertRule` subclasses, sorts/filters alerts, and builds `LogSummary` statistics. | `analyze`, `summarize`, `buildCompleteHourlyMap` |
| `src/logsentinel/service/LogSimulator.java` | Generates deterministic attack logs (`seed 42`), expected alert keys, and benign near-misses. | `generate`, `expectedAlertKeys`, `generateBenign` |
| `src/logsentinel/service/AlertExporter.java` | Generic CSV writer that saves any `List<? extends Exportable>` in UTF-8. | `save` |
| `src/logsentinel/service/LiveLogStore.java` | Thread-safe in-memory log store notifying `Runnable` listeners on every change. | `add`, `replaceAll`, `clear`, `snapshot`, `addChangeListener` |
| `src/logsentinel/service/NotificationTracker.java` | Tracks seen alert identity keys so live updates only alert on brand-new incidents. | `findNew`, `markAllSeen` |
| `src/logsentinel/service/DemoAccountService.java` | Authenticates the three fake demo accounts against SHA-256 hashes and logs attempts. | `authenticate`, `attemptLogin` |
| `src/logsentinel/ui/MainFrame.java` | Main dashboard window coordinating toolbar actions, alert table, details, banner, and chart. | `handleLoadFile`, `refreshDashboard`, `handleNewLiveAlerts` |
| `src/logsentinel/ui/HourlyChartPanel.java` | Custom `Graphics2D` panel drawing 24 hourly failed-login bars (red 0–4, blue 5–23). | `setFailuresPerHour`, `clear`, `paintComponent` |
| `src/logsentinel/ui/DemoLoginFrame.java` | Secondary login simulator window with single login and 1-second `Fail x5 burst` timer. | `handleSingleLogin`, `handleFailureBurst` |
| `src/logsentinel/ui/TestResultsDialog.java` | Modal dialog showing the 42 self-tests, detection metrics, benchmark time, and report export. | `buildLayout`, `saveReportFile` |
| `src/logsentinel/test/TestResult.java` | Immutable outcome record for one self-test (`id`, `name`, `passed`, `message`, `durationMs`). | `isPassed`, `getDurationMs` |
| `src/logsentinel/test/TestReport.java` | Aggregates `TestResult` items and computes totals, pass rate, and runtime using streams. | `getPassedCount`, `getPassRate`, `getTotalDurationMs` |
| `src/logsentinel/test/DetectionMetrics.java` | Computes TP, FP, FN, precision, recall, F1, and benign false alarms against ground truth. | `evaluateSimulator`, `compute` |
| `src/logsentinel/test/SelfTestRunner.java` | Executes all 42 tests and the 100k-entry benchmark, prints report, and saves `test-report.txt`. | `runAll`, `main`, `measurePerformanceMs` |

---

## 2. Paradigm Concept Map

### Object-Oriented Programming (OOP)

| Concept | Exact Location |
|---|---|
| **Interfaces** | `Detector` (`src/logsentinel/model/Detector.java`), `Exportable` (`src/logsentinel/model/Exportable.java`) |
| **Abstract class** | `AlertRule` (`src/logsentinel/model/AlertRule.java`) implementing `Detector` and providing `createAlert(...)` |
| **Inheritance & Overriding** | `BruteForceRule`, `PasswordSprayRule`, `OffHoursRule`, `CompromiseRule` extend `AlertRule` and override `evaluate(...)` |
| **Polymorphism** | `LogAnalyzer.rules` stores `List<AlertRule>` and calls `rule.evaluate(entries)` in `LogAnalyzer.analyze(List<LogEntry>)` |
| **Encapsulation & Immutability** | `LogEntry`, `Alert`, `LogSummary`, `TestResult`, `DetectionMetrics` use `private final` fields and read-only getters |
| **Method Overloading** | `LogAnalyzer.analyze(List<LogEntry>)` vs `analyze(List<LogEntry>, Severity)`; `LogParser.parse(File)` vs `parse(List<String>)` |
| **Generics** | `AlertExporter.save(File, String, List<T>)` with `<T extends Exportable>` |
| **Enums with methods** | `Severity` (`src/logsentinel/model/Severity.java`) with `getLabel()` and `isAtLeast(Severity)` |
| **Custom Checked Exception** | `InvalidLogFormatException` thrown in `LogParser.parseLine(...)` and caught in `MainFrame.handleLoadFile()` |

### Functional Programming (Java 8 Lambdas & Streams)

| Feature | Exact Location |
|---|---|
| `Collectors.groupingBy` | `BruteForceRule.evaluate` (failures by IP), `PasswordSprayRule.evaluate` (failures by IP), `CompromiseRule.evaluate` (entries by username), `LogAnalyzer.summarize` (alerts by severity and failures by hour) |
| `map`, `distinct`, `count` | `PasswordSprayRule.evaluate` (distinct usernames per IP), `LogAnalyzer.summarize` (distinct IPs and distinct users) |
| `flatMap` & `sorted` | `LogAnalyzer.analyze(List<LogEntry>)` combines all rule lists and sorts by severity reversed then time |
| `filter` & `map` | `OffHoursRule.evaluate` filters successful off-hours logins and maps them to `Alert`; `LogAnalyzer.analyze(entries, minimum)` filters by severity |
| `mapToLong` & `sum` | `TestReport.getTotalDurationMs()` sums test durations; `TestReport.getPassedCount()` uses `filter(TestResult::isPassed).count()` |
| `anyMatch` & `findFirst` | `MainFrame.handleNewLiveAlerts` checks for High/Critical and locates the first Critical alert |
| Method references & Lambdas | `LogAnalyzer.summarize` (`LogEntry::getIp`, `Alert::getSeverity`), `MainFrame` button/store listeners |

### Event-Driven Programming (Java Swing)

| Event / Listener | Exact Location |
|---|---|
| `SwingUtilities.invokeLater` | `Main.main` (GUI startup) and `MainFrame` constructor (`LiveLogStore` listener refresh on EDT) |
| `ActionListener` (buttons & dropdown) | `MainFrame.createToolbarPanel` (`Load`, `Simulate`, `Demo Login`, `Self-Tests`, `Show`, `Export`, `Clear`), `DemoLoginFrame.buildLayout`, `TestResultsDialog.buildLayout` |
| `ListSelectionListener` | `MainFrame.createCenterSplitPane` (`alertsTable.getSelectionModel().addListSelectionListener(...)`) |
| `javax.swing.Timer` | `DemoLoginFrame.handleFailureBurst` (1000 ms interval for 5 failures) and `MainFrame.createBannerPanel` (8000 ms auto-hide) |
| Observer callback (`Runnable`) | `LiveLogStore.addChangeListener` notifying `MainFrame` whenever entries change |

---

## 3. A1.1 Comparison: Counting Failed Logins per IP (Loop vs. Stream)

### Imperative Loop + `HashMap`

```java
Map<String, Integer> failuresByIp = new HashMap<String, Integer>();
for (LogEntry entry : entries) {
    if (!entry.isSuccess()) {
        String ip = entry.getIp();
        Integer current = failuresByIp.get(ip);
        failuresByIp.put(ip, current == null ? 1 : current + 1);
    }
}
```

### Functional Java 8 Stream

```java
Map<String, Long> failuresByIp = entries.stream()
        .filter(entry -> !entry.isSuccess())
        .collect(Collectors.groupingBy(LogEntry::getIp, Collectors.counting()));
```

**Comparison:** The loop explicitly manages the `HashMap` state, null checks, and counter increments step by step, which is easy to trace in a debugger. The stream version declares *what* should happen (keep failures, group by IP, count each group) in three readable lines without mutable accumulator boilerplate.

---

## 4. Flow of One Live Login Attempt (Button Click to Banner)

1. User clicks **Login** in `DemoLoginFrame` (`ActionListener` triggers `handleSingleLogin()`).
2. `DemoLoginFrame` trims the username; if empty, it updates `statusLabel` to `"Enter a username"` and stops without touching `LiveLogStore`.
3. Otherwise, `DemoLoginFrame` calls `DemoAccountService.attemptLogin(username, password, ip, logStore)`.
4. `DemoAccountService` hashes the password with `HashUtils.sha256(...)`, compares it to the stored SHA-256 digest, creates `new LogEntry(LocalDateTime.now(), cleanUser, ip, success)`, and calls `logStore.add(entry)`.
5. `LiveLogStore.add` appends the entry under synchronization and invokes its registered `Runnable` listener.
6. `MainFrame`'s listener checks `!suppressNextNotification` (`true` for live attempts) and schedules `refreshDashboard(true)` via `SwingUtilities.invokeLater(...)`.
7. `MainFrame.refreshDashboard(true)` reads `logStore.snapshot()`, runs `logAnalyzer.analyze(entries)`, updates the table, summary line, and `HourlyChartPanel`, and calls `handleNewLiveAlerts(allAlerts)`.
8. `NotificationTracker.findNew(allAlerts)` checks `alert.getIdentityKey()` (`ruleName|source|time`) and returns only previously unseen alerts.
9. If new alerts exist, `MainFrame` shows the red banner (`bannerHideTimer` starts for 8 seconds), beeps via `Toolkit.getDefaultToolkit().beep()` for High/Critical alerts, highlights the row in `alertsTable`, and displays a `JOptionPane` popup if any new alert is Critical.

---

## 5. Ten Likely Viva Questions & Short Answers

1. **Why is `AlertRule` an abstract class instead of putting everything in `Detector`?**
   `AlertRule` implements `Detector` and holds the shared fields (`name`, `severity`, `advice`) plus `createAlert(...)`, so each of the four subclasses avoids duplicating metadata code.
2. **Where is runtime polymorphism demonstrated?**
   `LogAnalyzer` holds a `List<AlertRule>` and calls `rule.evaluate(entries)` in `analyze(...)`; Java dispatches to `BruteForceRule`, `PasswordSprayRule`, `OffHoursRule`, or `CompromiseRule` at runtime.
3. **Why does `Severity` declare `MEDIUM, HIGH, CRITICAL` in that order?**
   Because enum `ordinal()` increases from `0` to `2`, `isAtLeast` works with `ordinal() >= minimum.ordinal()`, and `Comparator.comparing(Alert::getSeverity).reversed()` naturally sorts Critical first.
4. **How do you prevent duplicate notifications on the 6th and 7th brute-force failure?**
   `BruteForceRule` emits only one alert per IP for the earliest 60-second window, so its `Alert.getIdentityKey()` (`ruleName|source|time`) stays identical and `NotificationTracker` ignores it on later checks.
5. **Why does `DemoLoginFrame` use `javax.swing.Timer` instead of `Thread.sleep` for `Fail x5 burst`?**
   `Thread.sleep` on the Event Dispatch Thread freezes the entire Swing GUI, whereas `javax.swing.Timer` schedules one attempt per second on the EDT without blocking repainting or button clicks.
6. **Why does `LiveLogStore` take a `Runnable` listener instead of `MainFrame` directly?**
   Keeping `LiveLogStore` free of Swing imports separates the service layer from the UI layer and makes `LiveLogStore` easy to unit-test in `SelfTestRunner` (`V09`).
7. **How does `CompromiseRule` handle failures from multiple IPs for the same user?**
   It groups entries by `username` across all IPs, sorts chronologically, increments `consecutiveFailures` on each failure, fires if a success follows `>= 5` failures, and resets the counter to `0` on any success.
8. **Why does `CsvUtils.quote` wrap every field and double internal quotes?**
   RFC 4180 CSV requires fields containing commas or quotes to be enclosed in `"` with embedded `"` escaped as `""` so spreadsheets do not split descriptions across columns.
9. **How do you ensure Java 8 compatibility without external tools?**
   We avoid post-Java 8 APIs (`var`, `List.of`, `Stream.toList()`, `HexFormat`) and verify compilation using `javac --release 8`.
10. **What are the main limitations of this rule-based analyzer?**
    It uses fixed thresholds, only supports IPv4, keeps logs in memory, and uses simple heuristics that can miss slow attacks or raise false alarms on unusual legitimate logins.
