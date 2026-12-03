package logsentinel.model;

/**
 * Contract for model objects that can convert themselves into one CSV row.
 * Used by AlertExporter so export logic works generically on any Exportable type.
 */
// OOP: interface defining CSV export capability
public interface Exportable {

    /**
     * Converts this object into a single comma-separated line without a trailing newline.
     *
     * @return CSV-formatted row string
     */
    String toCsvLine();
}
