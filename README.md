# LogSentinel — Login Log Analyzer & Intrusion Alert Dashboard

LogSentinel is a defensive, Java 8-compatible Swing desktop application that reads CSV login logs, detects suspicious login behavior using four rule classes, displays color-coded alerts with recommended defensive actions, graphs failed logins across the 24 hours of the day, and supports live demo login testing with real-time notifications.

---

## Features

- **Log Parsing & Validation**: Reads CSV login logs (`timestamp,username,ip,result`), tolerates UTF-8 BOM and blank lines, skips optional headers, and reports bad lines with exact `Line N:` errors.
- **Four Intrusion Detection Rules**:
  - **Brute force** (High): 5+ failed logins from one IP within 60 seconds.
  - **Password spraying** (High): 5+ distinct usernames failing from one IP.
  - **Off-hours login** (Medium): Successful login between `00:00:00` and `04:59:59`.
  - **Possible compromised account** (Critical): Successful login after 5+ consecutive failures for the same username across any IPs.
- **Simple Swing Dashboard**: Alerts table, alert details panel, severity filter (`All alerts`, `High and above`, `Critical only`), summary counts, hand-drawn `HourlyChartPanel`, and UTF-8 CSV export.
- **Live Demo Login & Notifications**: Separate `Demo Login (fake accounts)` window backed by SHA-256 hashed fake accounts (`DemoAccountService`), `Fail x5 burst` timer, red top banner, beep on High/Critical alerts, and Critical popup dialog.
- **Self-Tests & Metrics**: 42 built-in tests (`SelfTestRunner`), precision/recall/F1 evaluation (`DetectionMetrics`), and a 100,000-entry performance benchmark.

---

## Compile, Run, and Test Commands

### Linux / macOS

```bash
mkdir -p out
javac -d out $(find src -name "*.java")
java -cp out logsentinel.Main
java -cp out logsentinel.test.SelfTestRunner
```

### Windows (Command Prompt)

```cmd
mkdir out
dir /s /b src\*.java > sources.txt
javac -d out @sources.txt
java -cp out logsentinel.Main
java -cp out logsentinel.test.SelfTestRunner
```

---

## Opening in Apache NetBeans

1. Open **File → New Project...**
2. Choose **Java with Ant → Java Project with Existing Sources** and click **Next**.
3. Select this project folder, then add the `src` folder under **Source Package Folders**.
4. Set the Main Class to `logsentinel.Main` in **Project Properties → Run**.
5. Run the project (`F6`), or run `logsentinel.test.SelfTestRunner` to execute all 42 self-tests.

---

## Live Demo Script

1. Click **Open Demo Login**.
2. Log in with `admin` / `demo123` from `192.168.1.50 (office)`: shows green `Login successful`, 1 entry recorded, no alert (unless run between `00:00` and `04:59`).
3. Switch the IP to `203.0.113.45 (attacker demo)`, keep username `admin`, and click **Fail x5 burst**:
   - Failures 1–4 produce no alert.
   - On the 5th failure, a **High - Brute force - 203.0.113.45** red banner appears, a beep plays, and the dashboard updates.
   - Clicking **Fail x5 burst** again creates no duplicate notification for the same brute-force incident.
4. Enter the correct password `demo123` from the same IP and click **Login**:
   - A **Critical - Possible compromised account - admin** alert triggers with banner, beep, and modal popup.

---

## Assumptions

- **Local system clock**: Live attempts in `DemoLoginFrame` use `LocalDateTime.now()`, so an `Off-hours login` alert will naturally trigger if you test a successful demo login between `00:00:00` and `04:59:59`.
- **Single-day simulation**: `LogSimulator.generate()` and `LogSimulator.generateBenign()` stamp entries with today's local date (`LocalDate.now()`).
- **Demo password hashing**: `DemoAccountService` uses plain SHA-256 (`HashUtils.sha256`) to stay dependency-free and simple; production systems should use slow, salted hashing such as bcrypt or PBKDF2.
- **CSV field validation**: Log parser splits strictly on `,` into four fields (`timestamp,username,ip,result`) and checks IPv4 octets in `0..255`.

---

## Known Limits

- **Fixed thresholds**: Rule thresholds (5 failures, 60 seconds, hours 0–4) are hardcoded constants rather than configurable policies.
- **IPv4 only**: The parser and rules validate dotted-quad IPv4 addresses and do not accept IPv6 addresses.
- **In-memory processing**: Entire log files are loaded into a `List<LogEntry>` in memory, which assumes files fit comfortably in RAM.
- **Heuristic rules**: Detection rules are simple heuristics, so real-world attackers can evade them (false negatives) and unusual legitimate traffic can trigger warnings (false positives).
- **Real-clock dependency on live demo**: Live demo logins depend on the machine's current hour when testing `Off-hours login`.
