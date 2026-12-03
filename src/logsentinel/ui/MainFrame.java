package logsentinel.ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.LogSummary;
import logsentinel.model.Severity;
import logsentinel.service.AlertExporter;
import logsentinel.service.DemoAccountService;
import logsentinel.service.InvalidLogFormatException;
import logsentinel.service.LiveLogStore;
import logsentinel.service.LogAnalyzer;
import logsentinel.service.LogParser;
import logsentinel.service.LogSimulator;
import logsentinel.service.NotificationTracker;
import logsentinel.test.SelfTestRunner;
import logsentinel.test.TestReport;
import logsentinel.util.TimeUtils;

/**
 * Main Swing dashboard window for LogSentinel.
 * Displays alerts, details, summary counts, 24-hour chart, live notification banner, and tools.
 */
public class MainFrame extends JFrame {

    private static final long serialVersionUID = 1L;

    // CSV header required when exporting visible alerts
    private static final String EXPORT_CSV_HEADER = "severity,rule,source,time,description";
    // How long (8 seconds) the top notification banner stays visible before auto-hiding
    private static final int BANNER_HIDE_DELAY_MS = 8000;
    // Default prompt shown in the details box before any alert is clicked
    private static final String EMPTY_DETAILS_TEXT =
            "Load a log file or click 'Simulate Attack' to begin.\n"
                    + "Click any alert row to view what happened and the recommended action.";

    private final LiveLogStore logStore;
    private final LogParser logParser;
    private final LogAnalyzer logAnalyzer;
    private final LogSimulator logSimulator;
    private final AlertExporter alertExporter;
    private final NotificationTracker notificationTracker;
    private final DemoAccountService demoAccountService;

    private JPanel bannerPanel;
    private JLabel bannerLabel;
    private Timer bannerHideTimer;

    private JComboBox<String> severityFilterBox;
    private DefaultTableModel alertsTableModel;
    private JTable alertsTable;
    private JTextArea detailsArea;
    private JLabel summaryLabel;
    private HourlyChartPanel chartPanel;

    private DemoLoginFrame demoLoginFrame;
    private List<Alert> displayedAlerts = new ArrayList<Alert>();
    private boolean suppressNextNotification = false;

    /**
     * Constructs the main dashboard window and subscribes to LiveLogStore changes.
     */
    public MainFrame() {
        this.logStore = new LiveLogStore();
        this.logParser = new LogParser();
        this.logAnalyzer = new LogAnalyzer();
        this.logSimulator = new LogSimulator();
        this.alertExporter = new AlertExporter();
        this.notificationTracker = new NotificationTracker();
        this.demoAccountService = new DemoAccountService();

        setTitle("LogSentinel - Login Log Analyzer & Intrusion Alert Dashboard");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1020, 700);
        setLocationRelativeTo(null);

        buildLayout();

        // EVENT-DRIVEN: refresh dashboard on the Swing EDT whenever LiveLogStore changes
        logStore.addChangeListener(() -> {
            final boolean checkNewAlerts = !suppressNextNotification;
            SwingUtilities.invokeLater(() -> refreshDashboard(checkNewAlerts));
        });
        refreshDashboard(false);
    }

    // Builds North (banner + toolbar), Center (table + details), and South (summary + chart)
    private void buildLayout() {
        setLayout(new BorderLayout(6, 6));

        JPanel northPanel = new JPanel(new BorderLayout());
        northPanel.add(createBannerPanel(), BorderLayout.NORTH);
        northPanel.add(createToolbarPanel(), BorderLayout.SOUTH);
        add(northPanel, BorderLayout.NORTH);

        add(createCenterSplitPane(), BorderLayout.CENTER);
        add(createSouthPanel(), BorderLayout.SOUTH);
    }

    // Creates the red notification banner across the top (hidden when no new live alert is active)
    private JPanel createBannerPanel() {
        bannerPanel = new JPanel(new BorderLayout(8, 0));
        bannerPanel.setBackground(new Color(185, 28, 28));
        bannerPanel.setBorder(BorderFactory.createEmptyBorder(6, 12, 6, 12));
        bannerPanel.setVisible(false);

        bannerLabel = new JLabel();
        bannerLabel.setForeground(Color.WHITE);
        bannerLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        JButton closeBannerButton = new JButton("X");
        closeBannerButton.addActionListener(e -> hideBanner());

        bannerPanel.add(bannerLabel, BorderLayout.CENTER);
        bannerPanel.add(closeBannerButton, BorderLayout.EAST);

        // EVENT-DRIVEN: auto-hide the notification banner after 8 seconds
        bannerHideTimer = new Timer(BANNER_HIDE_DELAY_MS, e -> hideBanner());
        bannerHideTimer.setRepeats(false);
        return bannerPanel;
    }

    // Creates a simple horizontal toolbar with all required dashboard actions
    private JPanel createToolbarPanel() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));

        JButton loadButton = new JButton("Load Log File...");
        JButton simulateButton = new JButton("Simulate Attack");
        JButton demoLoginButton = new JButton("Open Demo Login");
        JButton selfTestsButton = new JButton("Run Self-Tests");
        JButton exportButton = new JButton("Export Alerts CSV");
        JButton clearButton = new JButton("Clear");

        severityFilterBox = new JComboBox<String>(new String[]{
                "All alerts",
                "High and above",
                "Critical only"
        });

        // EVENT-DRIVEN: wire toolbar buttons and filter dropdown to action handlers
        loadButton.addActionListener(e -> handleLoadFile());
        simulateButton.addActionListener(e -> handleSimulateAttack());
        demoLoginButton.addActionListener(e -> openDemoLoginWindow());
        selfTestsButton.addActionListener(e -> runSelfTests());
        severityFilterBox.addActionListener(e -> refreshDashboard(false));
        exportButton.addActionListener(e -> handleExportCsv());
        clearButton.addActionListener(e -> handleClear());

        toolbar.add(loadButton);
        toolbar.add(simulateButton);
        toolbar.add(demoLoginButton);
        toolbar.add(selfTestsButton);
        toolbar.add(new JLabel("Show:"));
        toolbar.add(severityFilterBox);
        toolbar.add(exportButton);
        toolbar.add(clearButton);
        return toolbar;
    }

    // Creates the split pane with the read-only alerts table on the left and details area on the right
    private JSplitPane createCenterSplitPane() {
        String[] columns = {"Severity", "Rule", "Source", "Time"};
        alertsTableModel = new DefaultTableModel(columns, 0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        alertsTable = new JTable(alertsTableModel);
        alertsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        alertsTable.setRowHeight(24);
        alertsTable.getColumnModel().getColumn(0).setCellRenderer(new SeverityCellRenderer());

        // EVENT-DRIVEN: show full explanation and advice when the user selects a row
        alertsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelectedAlertDetails();
            }
        });

        detailsArea = new JTextArea(EMPTY_DETAILS_TEXT);
        detailsArea.setEditable(false);
        detailsArea.setLineWrap(true);
        detailsArea.setWrapStyleWord(true);
        detailsArea.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JSplitPane splitPane = new JSplitPane(
                JSplitPane.HORIZONTAL_SPLIT,
                new JScrollPane(alertsTable),
                new JScrollPane(detailsArea)
        );
        splitPane.setResizeWeight(0.62);
        return splitPane;
    }

    // Creates the bottom area holding the summary line and hourly bar chart
    private JPanel createSouthPanel() {
        JPanel southPanel = new JPanel(new BorderLayout(4, 4));
        southPanel.setBorder(BorderFactory.createEmptyBorder(4, 8, 8, 8));

        summaryLabel = new JLabel("No log loaded.");
        summaryLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        chartPanel = new HourlyChartPanel();
        chartPanel.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY));

        southPanel.add(summaryLabel, BorderLayout.NORTH);
        southPanel.add(chartPanel, BorderLayout.CENTER);
        return southPanel;
    }

    // Opens a file chooser, parses the log CSV, and replaces the store content without popups
    private void handleLoadFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileFilter(new FileNameExtensionFilter("CSV / Log Files (*.csv, *.txt)", "csv", "txt"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File file = chooser.getSelectedFile();
        try {
            List<LogEntry> parsed = logParser.parse(file);
            if (parsed.isEmpty()) {
                JOptionPane.showMessageDialog(
                        this,
                        "The file contains no log entries.",
                        "Empty Log File",
                        JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            replaceStoreWithoutNotifications(parsed);
        } catch (InvalidLogFormatException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    ex.getMessage(),
                    "Invalid Log Format",
                    JOptionPane.WARNING_MESSAGE);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Could not read file: " + ex.getMessage(),
                    "File Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    // Replaces store entries with simulated attack data without firing live alert popups
    private void handleSimulateAttack() {
        replaceStoreWithoutNotifications(logSimulator.generate());
    }

    // Clears the store and hides any active notification banner
    private void handleClear() {
        hideBanner();
        suppressNextNotification = true;
        try {
            logStore.clear();
        } finally {
            suppressNextNotification = false;
        }
    }

    // Suppresses live notifications while replacing the store during Load or Simulate Attack
    private void replaceStoreWithoutNotifications(List<LogEntry> entries) {
        hideBanner();
        suppressNextNotification = true;
        try {
            logStore.replaceAll(entries);
        } finally {
            suppressNextNotification = false;
        }
    }

    // Reuses a single DemoLoginFrame instance when the user opens Demo Login
    private void openDemoLoginWindow() {
        if (demoLoginFrame == null) {
            demoLoginFrame = new DemoLoginFrame(demoAccountService, logStore);
        }
        demoLoginFrame.setVisible(true);
        demoLoginFrame.toFront();
    }

    // Runs all self-tests with a wait cursor and opens the modal TestResultsDialog
    private void runSelfTests() {
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        TestReport report;
        try {
            report = SelfTestRunner.runAll();
        } finally {
            setCursor(Cursor.getDefaultCursor());
        }
        TestResultsDialog dialog = new TestResultsDialog(this, report);
        dialog.setVisible(true);
    }

    // Exports only the alerts currently visible in the table to a UTF-8 CSV file
    private void handleExportCsv() {
        if (displayedAlerts.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "There are no alerts to export.",
                    "Export Alerts CSV",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("alerts.csv"));
        chooser.setFileFilter(new FileNameExtensionFilter("CSV Files (*.csv)", "csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File file = chooser.getSelectedFile();
        if (!file.getName().toLowerCase().endsWith(".csv")) {
            file = new File(file.getParentFile(), file.getName() + ".csv");
        }

        try {
            alertExporter.save(file, EXPORT_CSV_HEADER, displayedAlerts);
            JOptionPane.showMessageDialog(
                    this,
                    "Exported " + displayedAlerts.size() + " alerts to " + file.getName() + ".",
                    "Export Complete",
                    JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Could not write CSV file: " + ex.getMessage(),
                    "Export Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    // Recomputes alerts, summary, and chart from the shared store, and checks for new live alerts
    private void refreshDashboard(boolean checkNewAlerts) {
        List<LogEntry> entries = logStore.snapshot();
        if (entries.isEmpty()) {
            displayedAlerts = new ArrayList<Alert>();
            alertsTableModel.setRowCount(0);
            summaryLabel.setText("No log loaded.");
            detailsArea.setText(EMPTY_DETAILS_TEXT);
            chartPanel.clear();
            return;
        }

        List<Alert> allAlerts = logAnalyzer.analyze(entries);
        Severity minimum = getSelectedMinimumSeverity();
        displayedAlerts = logAnalyzer.analyze(entries, minimum);

        alertsTableModel.setRowCount(0);
        for (Alert alert : displayedAlerts) {
            alertsTableModel.addRow(new Object[]{
                    alert.getSeverity(),
                    alert.getRuleName(),
                    alert.getSource(),
                    TimeUtils.format(alert.getTime())
            });
        }

        LogSummary summary = logAnalyzer.summarize(entries, allAlerts);
        summaryLabel.setText(String.format(
                "Entries: %d | Failed logins: %d | IPs: %d | Users: %d | Alerts: %d (Critical %d, High %d, Medium %d)",
                summary.getTotalEntries(),
                summary.getFailedLogins(),
                summary.getDistinctIps(),
                summary.getDistinctUsers(),
                summary.getTotalAlerts(),
                summary.getCriticalCount(),
                summary.getHighCount(),
                summary.getMediumCount()));

        chartPanel.setFailuresPerHour(summary.getFailuresPerHour());
        detailsArea.setText(displayedAlerts.isEmpty()
                ? "No alerts match the current filter."
                : "Select an alert row to view its details.");

        if (checkNewAlerts) {
            handleNewLiveAlerts(allAlerts);
        } else {
            // Bulk loads and simulations mark existing alerts as seen so no popups fire
            notificationTracker.markAllSeen(allAlerts);
        }
    }

    // Shows banner, plays beep for High/Critical, selects row, and shows popup only for Critical alerts
    private void handleNewLiveAlerts(List<Alert> allAlerts) {
        List<Alert> newAlerts = notificationTracker.findNew(allAlerts);
        if (newAlerts.isEmpty()) {
            return;
        }

        Alert topAlert = newAlerts.get(0);
        String extra = newAlerts.size() > 1 ? " (+" + (newAlerts.size() - 1) + " more)" : "";
        bannerLabel.setText("ALERT: " + topAlert.getSeverity().getLabel()
                + " - " + topAlert.getRuleName()
                + " - " + topAlert.getSource() + extra);
        bannerPanel.setVisible(true);
        bannerHideTimer.restart();

        // FUNCTIONAL: check whether any new alert is High or Critical
        boolean highOrCritical = newAlerts.stream()
                .anyMatch(alert -> alert.getSeverity().isAtLeast(Severity.HIGH));
        if (highOrCritical) {
            Toolkit.getDefaultToolkit().beep();
        }

        selectAlertRow(topAlert);

        // Show one modal popup only for a new Critical alert
        Alert criticalAlert = newAlerts.stream()
                .filter(alert -> alert.getSeverity() == Severity.CRITICAL)
                .findFirst()
                .orElse(null);
        if (criticalAlert != null) {
            JOptionPane.showMessageDialog(
                    this,
                    criticalAlert.getRuleName() + " for " + criticalAlert.getSource()
                            + "\n\n" + criticalAlert.getDescription(),
                    "Critical Security Alert",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    // Highlights the matching alert row in the table if visible under the active filter
    private void selectAlertRow(Alert target) {
        String targetKey = target.getIdentityKey();
        for (int i = 0; i < displayedAlerts.size(); i++) {
            if (targetKey.equals(displayedAlerts.get(i).getIdentityKey())) {
                alertsTable.setRowSelectionInterval(i, i);
                showSelectedAlertDetails();
                break;
            }
        }
    }

    // Hides the top notification banner and stops its auto-hide timer
    private void hideBanner() {
        if (bannerHideTimer != null && bannerHideTimer.isRunning()) {
            bannerHideTimer.stop();
        }
        if (bannerPanel != null) {
            bannerPanel.setVisible(false);
        }
    }

    // Displays full explanation and recommended action for the selected table row
    private void showSelectedAlertDetails() {
        int row = alertsTable.getSelectedRow();
        if (row < 0 || row >= displayedAlerts.size()) {
            return;
        }
        Alert alert = displayedAlerts.get(row);
        detailsArea.setText(
                "Severity: " + alert.getSeverity().getLabel() + "\n"
                        + "Rule: " + alert.getRuleName() + "\n"
                        + "Source: " + alert.getSource() + "\n"
                        + "Time: " + TimeUtils.format(alert.getTime()) + "\n\n"
                        + "What happened:\n" + alert.getDescription() + "\n\n"
                        + "Recommended action:\n" + alert.getAdvice()
        );
        detailsArea.setCaretPosition(0);
    }

    // Maps the Show combo box selection to a Severity threshold (null means show all)
    private Severity getSelectedMinimumSeverity() {
        int index = severityFilterBox.getSelectedIndex();
        if (index == 1) {
            return Severity.HIGH;
        }
        if (index == 2) {
            return Severity.CRITICAL;
        }
        return null;
    }

    /**
     * Simple table cell renderer that shows severity text bold and color-coded.
     */
    private static class SeverityCellRenderer extends DefaultTableCellRenderer {

        private static final long serialVersionUID = 1L;
        private static final Color CRITICAL_COLOR = new Color(153, 0, 0);
        private static final Color HIGH_COLOR = new Color(204, 68, 0);
        private static final Color MEDIUM_COLOR = new Color(180, 110, 0);

        @Override
        public Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {
            Component cell = super.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column);
            setFont(getFont().deriveFont(Font.BOLD));
            if (value instanceof Severity) {
                Severity severity = (Severity) value;
                if (severity == Severity.CRITICAL) {
                    setForeground(CRITICAL_COLOR);
                } else if (severity == Severity.HIGH) {
                    setForeground(HIGH_COLOR);
                } else {
                    setForeground(MEDIUM_COLOR);
                }
            }
            return cell;
        }
    }
}
