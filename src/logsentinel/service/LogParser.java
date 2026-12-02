package logsentinel.service;

import logsentinel.model.LogEntry;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Reads and validates login log records from a CSV file using Java standard I/O.
 * Supports UTF-8 (with optional BOM), optional headers, blank lines, and quoted CSV fields.
 */
public class LogParser {

    // Strict uuuu-MM-dd pattern rejects impossible dates such as 2026-02-30.
    private static final DateTimeFormatter STRICT_TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss").withResolverStyle(ResolverStyle.STRICT);

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    /**
     * Parses all login entries from the given CSV file.
     *
     * @throws IOException if the file cannot be read or contains no log records
     * @throws IllegalArgumentException if any record has invalid syntax or field values
     */
    public List<LogEntry> parseFile(File file) throws IOException {
        if (file == null || !file.exists() || !file.isFile()) {
            throw new FileNotFoundException("Log file not found: " + (file == null ? "null" : file.getPath()));
        }

        List<LogEntry> entries = new ArrayList<>();

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {

            String line;
            int lineNumber = 0;
            boolean checkedHeader = false;

            while ((line = reader.readLine()) != null) {
                lineNumber++;

                // Strip optional UTF-8 Byte Order Mark (BOM) from the start of the first line.
                if (lineNumber == 1 && line.startsWith("\uFEFF")) {
                    line = line.substring(1);
                }

                if (line.trim().isEmpty()) {
                    continue;
                }

                List<String> fields = parseCsvLine(line, lineNumber);

                // Skip an optional header row if present as the first non-blank line.
                if (!checkedHeader) {
                    checkedHeader = true;
                    if (isHeaderRow(fields)) {
                        continue;
                    }
                }

                entries.add(buildLogEntry(fields, lineNumber));
            }
        }

        if (entries.isEmpty()) {
            throw new IOException("The selected CSV file is empty or contains no login records.");
        }

        return entries;
    }

    /**
     * Splits a single CSV line into fields while respecting double-quoted values
     * (including commas and escaped quotes "" inside quoted fields).
     */
    List<String> parseCsvLine(String line, int lineNumber) {
        List<String> fields = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);

            if (inQuotes) {
                if (ch == '"') {
                    // Handle escaped quote ("") inside a quoted field.
                    if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                        current.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    current.append(ch);
                }
            } else {
                if (ch == '"') {
                    if (current.length() > 0) {
                        throw new IllegalArgumentException(
                                "Line " + lineNumber + ": Unexpected quote character inside unquoted field.");
                    }
                    inQuotes = true;
                } else if (ch == ',') {
                    fields.add(current.toString().trim());
                    current.setLength(0);
                } else {
                    current.append(ch);
                }
            }
        }

        if (inQuotes) {
            throw new IllegalArgumentException("Line " + lineNumber + ": Unclosed quoted CSV field.");
        }

        fields.add(current.toString().trim());
        return fields;
    }

    private boolean isHeaderRow(List<String> fields) {
        if (fields.size() != 4) {
            return false;
        }
        return "timestamp".equalsIgnoreCase(fields.get(0))
                && "username".equalsIgnoreCase(fields.get(1))
                && ("ip".equalsIgnoreCase(fields.get(2)) || "ip_address".equalsIgnoreCase(fields.get(2)))
                && "result".equalsIgnoreCase(fields.get(3));
    }

    private LogEntry buildLogEntry(List<String> fields, int lineNumber) {
        if (fields.size() != 4) {
            throw new IllegalArgumentException(
                    "Line " + lineNumber + ": Expected 4 CSV columns (timestamp,username,ip,result), found "
                            + fields.size() + ".");
        }

        LocalDateTime timestamp = parseTimestamp(fields.get(0), lineNumber);
        String username = validateUsername(fields.get(1), lineNumber);
        String ipAddress = validateIpv4(fields.get(2), lineNumber);
        boolean success = parseResult(fields.get(3), lineNumber);

        return new LogEntry(timestamp, username, ipAddress, success);
    }

    private LocalDateTime parseTimestamp(String raw, int lineNumber) {
        if (raw.isEmpty()) {
            throw new IllegalArgumentException("Line " + lineNumber + ": Timestamp cannot be empty.");
        }
        try {
            return LocalDateTime.parse(raw, STRICT_TIMESTAMP_FORMAT);
        } catch (DateTimeParseException ex) {
            throw new IllegalArgumentException(
                    "Line " + lineNumber + ": Invalid timestamp '" + raw
                            + "'. Expected format yyyy-MM-dd HH:mm:ss.");
        }
    }

    private String validateUsername(String raw, int lineNumber) {
        if (raw.isEmpty()) {
            throw new IllegalArgumentException("Line " + lineNumber + ": Missing username.");
        }
        for (int i = 0; i < raw.length(); i++) {
            if (Character.isISOControl(raw.charAt(i))) {
                throw new IllegalArgumentException(
                        "Line " + lineNumber + ": Username contains invalid control characters.");
            }
        }
        return raw;
    }

    private String validateIpv4(String raw, int lineNumber) {
        if (raw.isEmpty() || !IPV4_PATTERN.matcher(raw).matches()) {
            throw new IllegalArgumentException(
                    "Line " + lineNumber + ": Invalid IPv4 address '" + raw + "'.");
        }
        return raw;
    }

    private boolean parseResult(String raw, int lineNumber) {
        if ("SUCCESS".equals(raw)) {
            return true;
        }
        if ("FAIL".equals(raw)) {
            return false;
        }
        throw new IllegalArgumentException(
                "Line " + lineNumber + ": Invalid login result '" + raw
                        + "'. Expected SUCCESS or FAIL.");
    }
}
