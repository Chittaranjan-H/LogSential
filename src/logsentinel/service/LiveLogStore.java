package logsentinel.service;

import java.util.ArrayList;
import java.util.List;
import logsentinel.model.LogEntry;

/**
 * Shared in-memory store holding the active LogEntry list for the dashboard and demo login.
 * Notifies registered Runnable listeners on every change without depending on Swing directly.
 */
public class LiveLogStore {

    private final List<LogEntry> entries = new ArrayList<LogEntry>();
    // Uses Runnable listeners because observers only need a change signal and then read snapshot()
    private final List<Runnable> listeners = new ArrayList<Runnable>();

    /**
     * Appends one live login entry and notifies all registered change listeners.
     *
     * @param entry newly recorded login attempt
     */
    public void add(LogEntry entry) {
        if (entry == null) {
            return;
        }
        synchronized (entries) {
            entries.add(entry);
        }
        notifyListeners();
    }

    /**
     * Replaces all stored log entries (used by file load and attack simulation) and notifies listeners.
     *
     * @param newEntries new entries to display
     */
    public void replaceAll(List<LogEntry> newEntries) {
        synchronized (entries) {
            entries.clear();
            if (newEntries != null) {
                entries.addAll(newEntries);
            }
        }
        notifyListeners();
    }

    /**
     * Removes all entries from the store and notifies listeners.
     */
    public void clear() {
        synchronized (entries) {
            entries.clear();
        }
        notifyListeners();
    }

    /**
     * Returns a defensive copy of the current entries so callers cannot mutate internal state.
     *
     * @return shallow copy of stored LogEntry objects
     */
    public List<LogEntry> snapshot() {
        synchronized (entries) {
            return new ArrayList<LogEntry>(entries);
        }
    }

    /**
     * Returns the current number of entries in the store.
     *
     * @return entry count
     */
    public int size() {
        synchronized (entries) {
            return entries.size();
        }
    }

    /**
     * Registers a listener callback to run whenever entries are added, replaced, or cleared.
     *
     * @param listener Runnable callback
     */
    public void addChangeListener(Runnable listener) {
        if (listener == null) {
            return;
        }
        synchronized (listeners) {
            listeners.add(listener);
        }
    }

    // Copies listener references before invoking them to avoid holding locks during callbacks
    private void notifyListeners() {
        List<Runnable> currentListeners;
        synchronized (listeners) {
            currentListeners = new ArrayList<Runnable>(listeners);
        }
        for (Runnable listener : currentListeners) {
            listener.run();
        }
    }
}
