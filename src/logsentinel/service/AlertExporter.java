package logsentinel.service;

import logsentinel.model.Exportable;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Exports Exportable security alerts to a properly escaped UTF-8 CSV file.
 */
public class AlertExporter {

    /**
     * Writes the provided alerts to the target CSV file.
     *
     * @throws IllegalArgumentException if there are no alerts to export
     * @throws IOException if writing to the file fails
     */
    public void exportToCsv(List<? extends Exportable> items, File targetFile) throws IOException {
        if (items == null || items.isEmpty()) {
            throw new IllegalArgumentException("No alerts are available to export.");
        }
        if (targetFile == null) {
            throw new IllegalArgumentException("Target file cannot be null.");
        }

        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(targetFile), StandardCharsets.UTF_8))) {

            // Write the CSV header row using the first Exportable item's schema.
            writer.write(formatCsvRow(items.get(0).getCsvHeaders()));
            writer.newLine();

            for (Exportable item : items) {
                writer.write(formatCsvRow(item.toCsvFields()));
                writer.newLine();
            }
        }
    }

    private String formatCsvRow(String[] fields) {
        StringBuilder row = new StringBuilder();
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) {
                row.append(',');
            }
            row.append(escapeCsvValue(fields[i]));
        }
        return row.toString();
    }

    /**
     * Escapes values containing commas, quotes, or line breaks according to CSV rules.
     */
    String escapeCsvValue(String value) {
        if (value == null) {
            return "";
        }
        boolean needsQuotes = value.contains(",") || value.contains("\"")
                || value.contains("\n") || value.contains("\r");
        if (!needsQuotes) {
            return value;
        }
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
}
