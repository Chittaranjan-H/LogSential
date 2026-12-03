package logsentinel.model;

import java.util.List;

/**
 * Contract for any intrusion detection rule that inspects a list of login entries.
 * Returns zero or more alerts found in the supplied log entries.
 */
// OOP: interface defining a detection rule contract
public interface Detector {

    /**
     * Inspects all provided login entries and returns any matching alerts.
     *
     * @param entries login entries to analyze
     * @return list of triggered alerts
     */
    List<Alert> evaluate(List<LogEntry> entries);
}
