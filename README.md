# LogSentinel – Login Log Analyzer & Intrusion Alert Dashboard

**LogSentinel** is a standalone Java desktop cybersecurity application built with **Java** and **Java Swing** using **Java Standard Libraries only**. It analyzes login activity logs from CSV files (or built-in attack simulations), applies four independent intrusion detection rules, displays prioritized security alerts in an interactive dashboard, visualizes failed login activity per hour, and exports alerts to CSV.

---

## Key Features

- **CSV Log Ingestion & Validation**: Loads UTF-8 CSV files (with optional UTF-8 BOM, optional header row, blank lines, and quoted CSV fields), validates timestamps (`yyyy-MM-dd HH:mm:ss`), usernames, IPv4 addresses, and `SUCCESS`/`FAIL` statuses, and reports line-numbered errors.
- **Four Independent Security Detection Rules**:
  1. **Brute Force Detection (`HIGH`)**: 5 or more failed login attempts from the same source IP within a 60-second window.
  2. **Password Spraying Detection (`HIGH`)**: 5 or more distinct usernames targeted with failed logins from the same IP within a 60-second window.
  3. **Off-Hours Login Detection (`MEDIUM`)**: Successful login between `00:00:00` and `04:59:59`.
  4. **Possible Account Compromise (`CRITICAL`)**: 5 or more consecutive failed login attempts for the same username followed by a successful login (each success resets the counter).
- **Interactive Swing Dashboard**:
  - Summary cards for Total Attempts, Successful Logins, Failed Logins, Total Alerts, Unique IPs, Unique Usernames, and severity counts.
  - Color-coded Security Alerts table sorted by severity (Critical -> High -> Medium).
  - Severity filter (`All Alerts`, `Critical Only`, `High and Above`, `Medium and Above`).
  - Alert Details panel showing full explanation and recommended remediation action.
  - Custom `Graphics2D` 24-hour bar chart of failed login activity.
- **Attack Simulation**: Reproducible simulated dataset (~80 records, 23 failures, 8 unique IPs, 6 unique usernames) processed through the real detection engine.
- **CSV Export & Clear**: Export alerts to a properly escaped CSV file and reset the dashboard with confirmation.

---

## Technologies Used

- **Language**: Java (JDK 8+ compatible)
- **GUI & Charting**: Java Swing and Java AWT / `Graphics2D`
- **Libraries**: Java Standard Library only (`java.time`, `java.util.stream`, `java.io`, `javax.swing`, `java.awt`) — no external frameworks, databases, or third-party JARs.

---

## Project Structure

```text
LogSential/
├── sample_logs.csv
├── README.md
├── src/
│   └── logsentinel/
│       ├── Main.java
│       ├── model/
│       │   ├── Alert.java
│       │   ├── Exportable.java
│       │   ├── LogEntry.java
│       │   └── Severity.java
│       ├── rules/
│       │   ├── AlertRule.java
│       │   ├── BruteForceRule.java
│       │   ├── CompromiseRule.java
│       │   ├── OffHoursRule.java
│       │   └── PasswordSprayRule.java
│       ├── service/
│       │   ├── AlertExporter.java
│       │   ├── LogAnalyzer.java
│       │   ├── LogParser.java
│       │   └── LogSimulator.java
│       └── ui/
│           ├── AlertTableModel.java
│           ├── DashboardFrame.java
│           └── HourlyChartPanel.java
└── test/
    └── logsentinel/
        └── LogSentinelTest.java
```

---

## How to Open and Run

### Option 1: IntelliJ IDEA
1. Open IntelliJ IDEA and select **File -> Open...**
2. Select the `LogSential` folder (`D:\LogSential`).
3. Ensure a Project SDK (JDK 8 or higher) is configured in **File -> Project Structure -> Project**.
4. Right-click the `src` folder -> **Mark Directory as -> Sources Root** (if not already marked).
5. Open `src/logsentinel/Main.java` and click the green **Run** button next to `main`.

### Option 2: Apache NetBeans
1. Select **File -> New Project -> Java with Ant -> Java Project with Existing Sources** (or **Java Application**).
2. Set the project folder or add `src` as the Source Package Folder.
3. Set `logsentinel.Main` as the Main Class in **Project Properties -> Run**.
4. Click **Run Project** (`F6`).

### Option 3: Command Line (`javac` / `java`)
From the `D:\LogSential` folder:

```powershell
mkdir out
javac --release 8 -encoding UTF-8 -d out src\logsentinel\model\*.java src\logsentinel\rules\*.java src\logsentinel\service\*.java src\logsentinel\ui\*.java src\logsentinel\Main.java
java -cp out logsentinel.Main
```

To run the automated test suite:

```powershell
javac --release 8 -encoding UTF-8 -cp out -d out test\logsentinel\LogSentinelTest.java
java -cp out logsentinel.LogSentinelTest
```

---

## Using the Application

- **Load a CSV File**: Click **Load Log File** and select a CSV file (try the included `sample_logs.csv`). Expected columns:
  ```csv
  timestamp,username,ip,result
  2026-11-30 09:15:02,alice,10.0.0.11,SUCCESS
  2026-11-30 12:01:05,admin,203.0.113.45,FAIL
  ```
- **Simulate Attacks**: Click **Simulate Attack** to generate 80 deterministic login events containing brute-force, password-spraying, off-hours, and compromise activity.
- **Filter & Inspect**: Use the **Severity Filter** dropdown to narrow alerts, and click any row in the **Security Alerts** table to inspect its full explanation and recommended action.
- **Export Alerts**: Click **Export Alerts** to save all detected alerts to a CSV file.
- **Clear**: Click **Clear** and confirm to reset the dashboard to an empty state.

---

## Programming Paradigms Demonstrated

### 1. Object-Oriented Programming (OOP)
- **Encapsulation**: Domain classes (`LogEntry`, `Alert`, `AlertRule`) keep all fields `private` and expose controlled read access via getters.
- **Inheritance**: `BruteForceRule`, `PasswordSprayRule`, `OffHoursRule`, and `CompromiseRule` all extend the abstract base class `AlertRule`.
- **Polymorphism**: `LogAnalyzer` stores a `List<AlertRule>` and calls `rule.evaluate(entries)` on each rule through the parent `AlertRule` type without `instanceof` or conditional branching.
- **Abstraction**: `AlertRule` defines the abstract `evaluate` contract, and `Exportable` defines the CSV serialization contract implemented by `Alert`.

### 2. Functional Programming (Java 8)
- `LogAnalyzer` and `AlertRule` subclasses use **Streams**, **lambda expressions**, **method references**, `filter`, `map`, `sorted`, `distinct`, `flatMap`, and `Collectors.groupingBy` / `Collectors.counting` to:
  - Count successful/failed logins, unique IPs, and unique usernames.
  - Group failed attempts by IP address and entries by username.
  - Filter off-hours successful logins and severity-filtered alerts.
  - Aggregate hourly failed login counts for the chart.

### 3. Event-Driven Programming
- `DashboardFrame` connects `ActionListener` lambdas to **Load Log File**, **Simulate Attack**, **Export Alerts**, **Clear**, and the **Severity Filter** dropdown, plus a `ListSelectionListener` on the alerts `JTable`.
- `Main` starts the Swing GUI on the **Event Dispatch Thread (EDT)** using `SwingUtilities.invokeLater`.

---

## Class Overview (For Viva / Beginners)

| Class | Package | Responsibility |
|---|---|---|
| `Main` | `logsentinel` | Launches the application safely on the Swing EDT. |
| `LogEntry` | `logsentinel.model` | Immutable model for one login record (`timestamp`, `username`, `ipAddress`, `success`). |
| `Alert` | `logsentinel.model` | Security alert model implementing `Exportable` and `Comparable<Alert>`. |
| `Severity` | `logsentinel.model` | Enum (`CRITICAL`, `HIGH`, `MEDIUM`) with display labels and priority ordering. |
| `Exportable` | `logsentinel.model` | Interface for objects exportable as CSV rows. |
| `AlertRule` | `logsentinel.rules` | Abstract parent class for all detection rules with shared Stream/window helpers. |
| `BruteForceRule` | `logsentinel.rules` | Detects 5+ failed attempts from the same IP within 60 seconds. |
| `PasswordSprayRule` | `logsentinel.rules` | Detects 5+ distinct usernames failing from the same IP within 60 seconds. |
| `OffHoursRule` | `logsentinel.rules` | Detects successful logins between 12:00 AM and 4:59:59 AM. |
| `CompromiseRule` | `logsentinel.rules` | Detects a successful login after 5+ consecutive failures for the same user. |
| `LogParser` | `logsentinel.service` | Parses and validates UTF-8 CSV log files with line-numbered error reporting. |
| `LogAnalyzer` | `logsentinel.service` | Runs all `AlertRule`s polymorphically and computes statistics via Streams. |
| `LogSimulator` | `logsentinel.service` | Generates 80 deterministic `LogEntry` records using `Random(42L)`. |
| `AlertExporter` | `logsentinel.service` | Writes `Exportable` alerts to a properly escaped CSV file. |
| `DashboardFrame` | `logsentinel.ui` | Main Swing window containing cards, toolbar, table, details panel, and chart. |
| `AlertTableModel` | `logsentinel.ui` | `AbstractTableModel` adapter for displaying `Alert` objects in `JTable`. |
| `HourlyChartPanel` | `logsentinel.ui` | Custom `Graphics2D` panel drawing the 24-hour failed login bar chart. |
