package logsentinel.service;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import logsentinel.model.LogEntry;
import logsentinel.util.TimeUtils;

/**
 * Parses CSV login log files into immutable LogEntry objects.
 * Tolerates UTF-8 BOM, blank lines, and an optional header row starting with "timestamp".
 */
public class LogParser {

    // UTF-8 Byte Order Mark that Excel sometimes writes at the start of CSV files
    private static final String UTF8_BOM = "\uFEFF";
    // Required number of comma-separated columns per log entry line
    private static final int EXPECTED_COLUMNS = 4;
    // Maximum allowed value for an IPv4 address octet
    private static final int MAX_IPV4_OCTET = 255;

    /**
     * Reads all lines from a UTF-8 text/CSV file and parses them into LogEntry objects.
     *
     * @param file log file selected by the user
     * @return list of parsed LogEntry objects
     * @throws IOException               if the file cannot be read
     * @throws InvalidLogFormatException if any non-empty data line is malformed
     */
    // OOP: method overloading (File input delegates to List<String> parser)
    public List<LogEntry> parse(File file) throws IOException, InvalidLogFormatException {
        List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
        return parse(lines);
    }

    /**
     * Parses raw text lines into LogEntry objects while tracking real 1-based line numbers.
     *
     * @param lines raw lines from a log file
     * @return list of parsed LogEntry objects
     * @throws InvalidLogFormatException if any data line fails field validation
     */
    public List<LogEntry> parse(List<String> lines) throws InvalidLogFormatException {
        List<LogEntry> entries = new ArrayList<LogEntry>();
        if (lines == null || lines.isEmpty()) {
            return entries;
        }

        boolean headerChecked = false;
        for (int index = 0; index < lines.size(); index++) {
            int lineNumber = index + 1;
            String line = lines.get(index);
            if (line == null) {
                continue;
            }

            // Strip Excel BOM if present at the very beginning of the file
            if (lineNumber == 1 && line.startsWith(UTF8_BOM)) {
                line = line.substring(1);
            }

            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            // Skip optional header row on the first non-empty line
            if (!headerChecked) {
                headerChecked = true;
                if (trimmed.toLowerCase().startsWith("timestamp")) {
                    continue;
                }
            }

            entries.add(parseLine(trimmed, lineNumber));
        }
        return entries;
    }

    // Parses and validates one CSV data line into a LogEntry
    private LogEntry parseLine(String line, int lineNumber) throws InvalidLogFormatException {
        String[] parts = line.split(",", -1);
        if (parts.length != EXPECTED_COLUMNS) {
            throw new InvalidLogFormatException(
                    "Line " + lineNumber + ": expected 4 fields but found " + parts.length + " fields.");
        }

        LocalDateTime timestamp = parseTimestamp(parts[0].trim(), lineNumber);
        String username = parseUsername(parts[1].trim(), lineNumber);
        String ip = parseIp(parts[2].trim(), lineNumber);
        boolean success = parseResult(parts[3].trim(), lineNumber);

        return new LogEntry(timestamp, username, ip, success);
    }

    // Parses timestamp in yyyy-MM-dd HH:mm:ss format
    private LocalDateTime parseTimestamp(String rawTime, int lineNumber) throws InvalidLogFormatException {
        try {
            return TimeUtils.parse(rawTime);
        } catch (DateTimeParseException ex) {
            throw new InvalidLogFormatException(
                    "Line " + lineNumber + ": invalid timestamp '" + rawTime
                            + "' (expected yyyy-MM-dd HH:mm:ss).",
                    ex);
        }
    }

    // Ensures the username field is present
    private String parseUsername(String rawUser, int lineNumber) throws InvalidLogFormatException {
        if (rawUser.isEmpty()) {
            throw new InvalidLogFormatException("Line " + lineNumber + ": username must not be empty.");
        }
        return rawUser;
    }

    // Validates IPv4 dotted-quad format with octets in 0..255
    private String parseIp(String rawIp, int lineNumber) throws InvalidLogFormatException {
        if (!isValidIpv4(rawIp)) {
            throw new InvalidLogFormatException("Line " + lineNumber + ": invalid IP address '" + rawIp + "'.");
        }
        return rawIp;
    }

    // Parses SUCCESS, FAIL, or FAILED (case-insensitive)
    private boolean parseResult(String rawResult, int lineNumber) throws InvalidLogFormatException {
        if ("SUCCESS".equalsIgnoreCase(rawResult)) {
            return true;
        }
        if ("FAIL".equalsIgnoreCase(rawResult) || "FAILED".equalsIgnoreCase(rawResult)) {
            return false;
        }
        throw new InvalidLogFormatException(
                "Line " + lineNumber + ": invalid result '" + rawResult
                        + "' (expected SUCCESS, FAIL, or FAILED).");
    }

    // Checks that an IP string has four numeric octets between 0 and 255
    private boolean isValidIpv4(String ip) {
        if (ip.isEmpty()) {
            return false;
        }
        String[] octets = ip.split("\\.", -1);
        if (octets.length != EXPECTED_COLUMNS) {
            return false;
        }
        for (int i = 0; i < octets.length; i++) {
            String octet = octets[i];
            if (octet.isEmpty() || octet.length() > 3) {
                return false;
            }
            for (int c = 0; c < octet.length(); c++) {
                if (!Character.isDigit(octet.charAt(c))) {
                    return false;
                }
            }
            int value = Integer.parseInt(octet);
            if (value < 0 || value > MAX_IPV4_OCTET) {
                return false;
            }
        }
        return true;
    }
}
