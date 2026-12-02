package logsentinel.service;

import logsentinel.model.LogEntry;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;

/**
 * Generates a reproducible set of realistic login records containing normal activity
 * as well as brute-force, password-spraying, off-hours, and compromise scenarios.
 * All generated entries are passed through the real LogAnalyzer detection engine.
 */
public class LogSimulator {

    private static final long FIXED_SEED = 42L;
    private static final LocalDate BASE_DATE = LocalDate.of(2026, 11, 30);

    private static final String[] NORMAL_USERS = {"alice", "bob", "charlie", "david", "emma"};
    private static final String[] NORMAL_IPS = {
        "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15"
    };

    private static final String BRUTE_FORCE_IP = "203.0.113.45";
    private static final String PASSWORD_SPRAY_IP = "198.51.100.77";
    private static final String EXTERNAL_COMPROMISE_IP = "192.0.2.88";

    /**
     * Generates 80 deterministic LogEntry objects covering:
     * - 57 successful logins (54 normal daytime, 2 off-hours, 1 post-failure compromise)
     * - 23 failed logins (7 normal typos, 6 brute-force, 5 password-spray, 5 compromise)
     * - 8 unique IP addresses and 6 unique usernames
     */
    public List<LogEntry> generateSimulatedLogs() {
        Random random = new Random(FIXED_SEED);
        List<LogEntry> entries = new ArrayList<>();

        // 1. Two off-hours successful logins (triggers 2 MEDIUM alerts).
        entries.add(entry(2, 14, 22, "emma", NORMAL_IPS[4], true));
        entries.add(entry(3, 42, 10, "bob", EXTERNAL_COMPROMISE_IP, true));

        // 2. Normal daytime successful login for admin so all 6 usernames have legitimate context.
        entries.add(entry(9, 5, 12, "admin", NORMAL_IPS[0], true));

        // 3. Brute-force attack against admin (6 fails in 40 seconds -> 1 HIGH alert).
        for (int i = 0; i < 6; i++) {
            entries.add(entry(12, 5, 10 + (i * 8), "admin", BRUTE_FORCE_IP, false));
        }

        // 4. Password-spraying attack against 5 users from one IP (5 fails in 36s -> 1 HIGH alert).
        for (int i = 0; i < NORMAL_USERS.length; i++) {
            entries.add(entry(14, 30, 5 + (i * 9), NORMAL_USERS[i], PASSWORD_SPRAY_IP, false));
        }

        // 5. Normal daytime successes right after the spray so each user's failure streak resets to 0.
        for (int i = 0; i < NORMAL_USERS.length; i++) {
            entries.add(entry(15, 5 + i * 4, random.nextInt(50), NORMAL_USERS[i], NORMAL_IPS[i], true));
        }

        // 6. Account compromise sequence for david (5 spaced failures + 1 success -> 1 CRITICAL alert).
        for (int i = 0; i < 5; i++) {
            entries.add(entry(16, 10 + (i * 2), 0, "david", EXTERNAL_COMPROMISE_IP, false));
        }
        entries.add(entry(16, 20, 0, "david", EXTERNAL_COMPROMISE_IP, true));

        // 7. Seven isolated normal failed logins (typos) followed later by normal successes.
        int[] typoHours = {8, 9, 10, 11, 13, 17, 18};
        for (int i = 0; i < typoHours.length; i++) {
            int userIdx = i % NORMAL_USERS.length;
            String ip = (i == 3) ? EXTERNAL_COMPROMISE_IP : NORMAL_IPS[userIdx];
            entries.add(entry(typoHours[i], 15, random.nextInt(45), NORMAL_USERS[userIdx], ip, false));
            entries.add(entry(typoHours[i], 16, random.nextInt(45), NORMAL_USERS[userIdx], NORMAL_IPS[userIdx], true));
        }

        // 8. Remaining 41 normal daytime successful logins (total = 80 records, 57 success, 23 fail).
        int[] safeDaytimeHours = {8, 9, 10, 11, 13, 14, 15, 17, 18, 19};
        for (int i = 0; i < 41; i++) {
            int userIdx = random.nextInt(NORMAL_USERS.length);
            int hour = safeDaytimeHours[random.nextInt(safeDaytimeHours.length)];
            int minute = 20 + random.nextInt(39);
            int second = random.nextInt(60);

            // Avoid overlapping david's afternoon window or the 14:30 spray minute.
            if (hour == 14 && minute == 30) {
                minute = 45;
            }
            entries.add(entry(hour, minute, second, NORMAL_USERS[userIdx], NORMAL_IPS[userIdx], true));
        }

        entries.sort(Comparator.comparing(LogEntry::getTimestamp));
        return entries;
    }

    private LogEntry entry(int hour, int minute, int second, String username, String ip, boolean success) {
        LocalDateTime timestamp = LocalDateTime.of(BASE_DATE, LocalTime.of(hour, minute, second));
        return new LogEntry(timestamp, username, ip, success);
    }
}
