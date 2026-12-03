package logsentinel.service;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import logsentinel.model.Exportable;

/**
 * Exports any list of Exportable model objects to a UTF-8 CSV file.
 * Uses Java generics so export logic is independent of concrete alert classes.
 */
public class AlertExporter {

    /**
     * Writes a header row followed by one CSV line per item using UTF-8 encoding.
     *
     * @param file   destination file chosen by the user
     * @param header header row text without trailing newline
     * @param items  exportable objects to write
     * @param <T>    any model type implementing Exportable
     * @throws IOException if writing to disk fails
     */
    // OOP: generic method bounded by Exportable interface
    public <T extends Exportable> void save(File file, String header, List<T> items) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8)) {
            writer.write(header);
            writer.newLine();
            for (T item : items) {
                writer.write(item.toCsvLine());
                writer.newLine();
            }
        }
    }
}
