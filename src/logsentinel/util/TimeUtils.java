package logsentinel.util;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Shared date and time formatting helpers for LogSentinel.
 * Uses a single fixed timestamp format (yyyy-MM-dd HH:mm:ss) across parsing, display, and export.
 */
public final class TimeUtils {

    // Standard timestamp pattern expected in log files and displayed in alerts
    private static final DateTimeFormatter LOG_TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    // Private constructor prevents instantiation of this helper class
    private TimeUtils() {
    }

    /**
     * Parses a timestamp string in yyyy-MM-dd HH:mm:ss format into a LocalDateTime.
     *
     * @param text raw timestamp text
     * @return parsed LocalDateTime
     */
    public static LocalDateTime parse(String text) {
        return LocalDateTime.parse(text, LOG_TIME_FORMAT);
    }

    /**
     * Formats a LocalDateTime into the standard yyyy-MM-dd HH:mm:ss string.
     *
     * @param time timestamp to format
     * @return formatted timestamp text
     */
    public static String format(LocalDateTime time) {
        return time.format(LOG_TIME_FORMAT);
    }
}
