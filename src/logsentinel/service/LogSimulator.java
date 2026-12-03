package logsentinel.service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import logsentinel.model.LogEntry;

/**
 * Generates deterministic synthetic login logs for attack simulation, benign near-misses,
 * and ground-truth detection metrics evaluation.
 */
public class LogSimulator {

    // Fixed seed ensures generate() always produces the exact same 80 entries and 23 failures
    private static final long SIMULATION_SEED = 42L;
    // Start of normal workday traffic (09:00:00) in seconds after midnight
    private static final int WORKDAY_START_SECONDS = 9 * 3600;
    // Duration of normal workday window (9 hours: 09:00 to 18:00) in seconds
    private static final int WORKDAY_SPAN_SECONDS = 9 * 3600;
    // Logins generated per normal user
    private static final int LOGINS_PER_NORMAL_USER = 12;
    // Approximate percentage chance (8%) of a normal user mistyping a password
    private static final int NORMAL_FAILURE_PERCENT = 8;

    /**
     * Generates the standard 80-entry simulated attack log dated today.
     *
     * @return chronological list of 80 LogEntry records
     */
    public List<LogEntry> generate() {
        Random random = new Random(SIMULATION_SEED);
        LocalDateTime midnight = LocalDate.now().atStartOfDay();
        List<LogEntry> entries = new ArrayList<LogEntry>();

        // 1. Normal daytime traffic for 5 users (60 entries)
        String[] users = {"alice", "bob", "carol", "dave", "erin"};
        String[] ips = {"10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15"};
        for (int u = 0; u < users.length; u++) {
            for (int i = 0; i < LOGINS_PER_NORMAL_USER; i++) {
                // Draw time first, then failure chance, to keep the deterministic sequence exact
                int secondsOffset = WORKDAY_START_SECONDS + random.nextInt(WORKDAY_SPAN_SECONDS);
                boolean success = !(random.nextInt(100) < NORMAL_FAILURE_PERCENT);
                entries.add(new LogEntry(midnight.plusSeconds(secondsOffset), users[u], ips[u], success));
            }
        }

        // 2. Brute force and account takeover: 12 failures spaced 3s apart from 02:40:00, then success at 02:40:41
        LocalDateTime bruteStart = midnight.plusHours(2).plusMinutes(40);
        for (int i = 0; i < 12; i++) {
            entries.add(new LogEntry(bruteStart.plusSeconds(i * 3L), "admin", "203.0.113.45", false));
        }
        entries.add(new LogEntry(bruteStart.plusSeconds(41), "admin", "203.0.113.45", true));

        // 3. Password spraying: 1 failure against each of 6 users starting 14:05:00, 20s apart
        LocalDateTime sprayStart = midnight.plusHours(14).plusMinutes(5);
        String[] sprayTargets = {"alice", "bob", "carol", "dave", "erin", "admin"};
        for (int i = 0; i < sprayTargets.length; i++) {
            entries.add(new LogEntry(sprayStart.plusSeconds(i * 20L), sprayTargets[i], "198.51.100.77", false));
        }

        // 4. Odd off-hours login by bob at 03:12:09
        LocalDateTime oddTime = midnight.plusHours(3).plusMinutes(12).plusSeconds(9);
        entries.add(new LogEntry(oddTime, "bob", "192.0.2.10", true));

        // Sort chronologically before returning
        entries.sort(Comparator.comparing(LogEntry::getTimestamp));
        return entries;
    }

    /**
     * Returns the five expected ruleName|source pairs for generate() used by DetectionMetrics.
     *
     * @return immutable set of ground-truth alert keys
     */
    public Set<String> expectedAlertKeys() {
        return Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList(
                "Brute force|203.0.113.45",
                "Password spraying|198.51.100.77",
                "Off-hours login|admin @ 203.0.113.45",
                "Off-hours login|bob @ 192.0.2.10",
                "Possible compromised account|admin"
        )));
    }

    /**
     * Generates a benign log of near-miss events that must raise zero alerts.
     *
     * @return chronological list of benign near-miss entries
     */
    public List<LogEntry> generateBenign() {
        LocalDateTime midnight = LocalDate.now().atStartOfDay();
        List<LogEntry> entries = new ArrayList<LogEntry>();

        // gina: 4 failures 10s apart at 10:00 (below threshold of 5)
        LocalDateTime ginaStart = midnight.plusHours(10);
        for (int i = 0; i < 4; i++) {
            entries.add(new LogEntry(ginaStart.plusSeconds(i * 10L), "gina", "10.1.1.1", false));
        }

        // hari: 5 failures 90s apart at 11:00 (too spread out for 60s brute-force window, no success after)
        LocalDateTime hariStart = midnight.plusHours(11);
        for (int i = 0; i < 5; i++) {
            entries.add(new LogEntry(hariStart.plusSeconds(i * 90L), "hari", "10.1.1.2", false));
        }

        // 10.1.1.3: failures against only 4 different usernames at 12:00 (below spray threshold of 5)
        LocalDateTime sprayNearMiss = midnight.plusHours(12);
        for (int i = 1; i <= 4; i++) {
            entries.add(new LogEntry(sprayNearMiss.plusSeconds((i - 1) * 20L), "u" + i, "10.1.1.3", false));
        }

        // ira: success at exactly 05:00:00 (off-hours ends at 04:59:59)
        entries.add(new LogEntry(midnight.plusHours(5), "ira", "10.1.1.4", true));

        // jay: failure at 03:00:00 (off-hours only checks successful logins)
        entries.add(new LogEntry(midnight.plusHours(3), "jay", "10.1.1.5", false));

        // kim: 4 failures 2 minutes apart at 13:00, then success at 13:09 (below 5 consecutive failures)
        LocalDateTime kimStart = midnight.plusHours(13);
        for (int i = 0; i < 4; i++) {
            entries.add(new LogEntry(kimStart.plusMinutes(i * 2L), "kim", "10.1.1.6", false));
        }
        entries.add(new LogEntry(kimStart.plusMinutes(9), "kim", "10.1.1.6", true));

        entries.sort(Comparator.comparing(LogEntry::getTimestamp));
        return entries;
    }
}
