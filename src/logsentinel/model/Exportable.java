package logsentinel.model;

/**
 * Abstraction for objects whose fields can be exported into a tabular CSV format.
 * Demonstrates the OOP Abstraction principle with a clear, practical purpose.
 */
public interface Exportable {

    /**
     * Returns the column header names for CSV export.
     */
    String[] getCsvHeaders();

    /**
     * Returns the ordered field values representing this object as a CSV row.
     */
    String[] toCsvFields();
}
