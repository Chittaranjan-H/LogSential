package logsentinel.ui;

import logsentinel.model.Alert;
import logsentinel.model.Severity;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Table model connecting a list of Alert objects to the Swing JTable.
 */
public class AlertTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
        "Severity", "Detection Rule", "Username", "Source IP", "Timestamp", "Description"
    };

    private final List<Alert> alerts = new ArrayList<>();

    public void setAlerts(List<Alert> newAlerts) {
        alerts.clear();
        if (newAlerts != null) {
            alerts.addAll(newAlerts);
        }
        fireTableDataChanged();
    }

    public void clear() {
        alerts.clear();
        fireTableDataChanged();
    }

    public Alert getAlertAt(int rowIndex) {
        if (rowIndex < 0 || rowIndex >= alerts.size()) {
            return null;
        }
        return alerts.get(rowIndex);
    }

    @Override
    public int getRowCount() {
        return alerts.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        if (columnIndex == 0) {
            return Severity.class;
        }
        return String.class;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        Alert alert = alerts.get(rowIndex);
        switch (columnIndex) {
            case 0:
                return alert.getSeverity();
            case 1:
                return alert.getRuleName();
            case 2:
                return alert.getUsername();
            case 3:
                return alert.getSourceIp();
            case 4:
                return alert.getFormattedTimestamp();
            case 5:
                return alert.getDescription();
            default:
                return "";
        }
    }
}
