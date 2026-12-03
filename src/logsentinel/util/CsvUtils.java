package logsentinel.util;

/**
 * Helper methods for formatting CSV output fields safely.
 * Wraps values in quotes and doubles any inner quote characters so exported files open cleanly.
 */
public final class CsvUtils {

    // Private constructor prevents creating objects of this utility class
    private CsvUtils() {
    }

    /**
     * Wraps a field value in double quotes and doubles any embedded double quotes.
     *
     * @param value text to format for CSV output
     * @return quoted CSV field
     */
    public static String quote(String value) {
        String safeValue = value == null ? "" : value;
        String escaped = safeValue.replace("\"", "\"\"");
        return "\"" + escaped + "\"";
    }
}
