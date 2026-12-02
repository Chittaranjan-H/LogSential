package logsentinel.ui;

import logsentinel.model.Alert;
import logsentinel.model.LogEntry;
import logsentinel.model.Severity;
import logsentinel.service.AlertExporter;
import logsentinel.service.LogAnalyzer;
import logsentinel.service.LogParser;
import logsentinel.service.LogSimulator;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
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
import javax.swing.SwingConstants;
import javax.swing.border.EmptyBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Main Java Swing dashboard window for LogSentinel.
 * Demonstrates Event-Driven Programming via ActionListeners and ListSelectionListeners,
 * keeping all detection logic delegated to the service layer.
 */
public class DashboardFrame extends JFrame {

    // Color palette tailored for a clean cybersecurity dashboard.
    private static final Color NAVY_DARK = new Color(15, 23, 42);
    private static final Color NAVY_SLATE = new Color(30, 41, 59);
    private static final Color BG_LIGHT = new Color(241, 245, 249);
    private static final Color CARD_BG = Color.WHITE;
    private static final Color BORDER_LIGHT = new Color(203, 213, 225);
    private static final Color TEXT_PRIMARY = new Color(15, 23, 42);
    private static final Color TEXT_MUTED = new Color(100, 116, 139);

    private static final Color CRITICAL_COLOR = new Color(220, 38, 38);
    private static final Color HIGH_COLOR = new Color(234, 88, 12);
    private static final Color MEDIUM_COLOR = new Color(202, 138, 4);
    private static final Color SUCCESS_COLOR = new Color(22, 163, 74);
    private static final Color PRIMARY_BLUE = new Color(37, 99, 235);

    private static final String FILTER_ALL = "All Alerts";
    private static final String FILTER_CRITICAL = "Critical Only";
    private static final String FILTER_HIGH_ABOVE = "High and Above";
    private static final String FILTER_MEDIUM_ABOVE = "Medium and Above";

    // Services (kept separate from UI logic).
    private final LogParser logParser = new LogParser();
    private final LogAnalyzer logAnalyzer = new LogAnalyzer();
    private final LogSimulator logSimulator = new LogSimulator();
    private final AlertExporter alertExporter = new AlertExporter();

    // Application state.
    private final List<LogEntry> currentEntries = new ArrayList<>();
    private final List<Alert> allAlerts = new ArrayList<>();
    private String currentSourceName = "";

    // Top status & toolbar controls.
    private JLabel datasetStatusLabel;
    private JButton loadButton;
    private JButton simulateButton;
    private JButton exportButton;
    private JButton clearButton;

    // Summary card labels.
    private JLabel totalAttemptsValue;
    private JLabel successfulLoginsValue;
    private JLabel failedLoginsValue;
    private JLabel totalAlertsValue;
    private JLabel uniqueIpsValue;
    private JLabel uniqueUsersValue;
    private JLabel criticalCountValue;
    private JLabel highCountValue;
    private JLabel mediumCountValue;

    // Alert table & filter controls.
    private JComboBox<String> severityFilterCombo;
    private JLabel tableStatusLabel;
    private AlertTableModel alertTableModel;
    private JTable alertsTable;

    // Alert details panel controls.
    private JLabel detailSeverityBadge;
    private JLabel detailRuleValue;
    private JLabel detailUserValue;
    private JLabel detailIpValue;
    private JLabel detailTimeValue;
    private JTextArea detailExplanationArea;
    private JTextArea detailActionArea;

    // Bottom activity chart.
    private HourlyChartPanel hourlyChartPanel;

    public DashboardFrame() {
        super("LogSentinel - Login Log Analyzer & Intrusion Alert Dashboard");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(1080, 720));
        setPreferredSize(new Dimension(1240, 800));

        initializeLayout();
        registerEventListeners();
        resetDetailsPanel();
        updateEmptyStateIndicators();

        pack();
        setLocationRelativeTo(null);
    }

    private void initializeLayout() {
        JPanel root = new JPanel(new BorderLayout(0, 10));
        root.setBackground(BG_LIGHT);

        root.add(createHeaderAndToolbar(), BorderLayout.NORTH);

        JPanel bodyPanel = new JPanel(new BorderLayout(0, 10));
        bodyPanel.setBackground(BG_LIGHT);
        bodyPanel.setBorder(new EmptyBorder(0, 14, 14, 14));

        bodyPanel.add(createSummarySection(), BorderLayout.NORTH);
        bodyPanel.add(createMainContentSplitPane(), BorderLayout.CENTER);

        hourlyChartPanel = new HourlyChartPanel();
        bodyPanel.add(hourlyChartPanel, BorderLayout.SOUTH);

        root.add(bodyPanel, BorderLayout.CENTER);
        setContentPane(root);
    }

    private JPanel createHeaderAndToolbar() {
        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.setBackground(NAVY_DARK);

        // Top branding bar.
        JPanel headerBar = new JPanel(new BorderLayout(16, 0));
        headerBar.setBackground(NAVY_DARK);
        headerBar.setBorder(new EmptyBorder(12, 18, 12, 18));

        JPanel brandPanel = new JPanel();
        brandPanel.setLayout(new BoxLayout(brandPanel, BoxLayout.Y_AXIS));
        brandPanel.setOpaque(false);

        JLabel titleLabel = new JLabel("LogSentinel");
        titleLabel.setFont(new Font("SansSerif", Font.BOLD, 22));
        titleLabel.setForeground(Color.WHITE);

        JLabel descLabel = new JLabel(
                "Login Log Analyzer & Intrusion Alert Dashboard  |  Defensive Security Monitoring");
        descLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        descLabel.setForeground(new Color(148, 163, 184));

        brandPanel.add(titleLabel);
        brandPanel.add(Box.createVerticalStrut(2));
        brandPanel.add(descLabel);

        datasetStatusLabel = new JLabel("Ready - No log data loaded");
        datasetStatusLabel.setFont(new Font("SansSerif", Font.BOLD, 12));
        datasetStatusLabel.setForeground(new Color(203, 213, 225));
        datasetStatusLabel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(51, 65, 85)),
                new EmptyBorder(6, 12, 6, 12)
        ));

        headerBar.add(brandPanel, BorderLayout.WEST);
        headerBar.add(datasetStatusLabel, BorderLayout.EAST);

        // Action toolbar.
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 8));
        toolbar.setBackground(NAVY_SLATE);
        toolbar.setBorder(new EmptyBorder(2, 12, 4, 12));

        loadButton = createActionButton("Load Log File", PRIMARY_BLUE, Color.WHITE);
        simulateButton = createActionButton("Simulate Attack", HIGH_COLOR, Color.WHITE);
        exportButton = createActionButton("Export Alerts", SUCCESS_COLOR, Color.WHITE);
        clearButton = createActionButton("Clear", new Color(71, 85, 105), Color.WHITE);

        toolbar.add(loadButton);
        toolbar.add(simulateButton);
        toolbar.add(exportButton);
        toolbar.add(clearButton);

        wrapper.add(headerBar, BorderLayout.NORTH);
        wrapper.add(toolbar, BorderLayout.SOUTH);
        return wrapper;
    }

    private JButton createActionButton(String text, Color bg, Color fg) {
        JButton button = new JButton(text);
        button.setFont(new Font("SansSerif", Font.BOLD, 12));
        button.setBackground(bg);
        button.setForeground(fg);
        button.setOpaque(true);
        button.setContentAreaFilled(true);
        button.setBorderPainted(false);
        button.setFocusPainted(false);
        button.setBorder(new EmptyBorder(8, 16, 8, 16));
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return button;
    }

    private JPanel createSummarySection() {
        JPanel section = new JPanel(new BorderLayout(0, 8));
        section.setOpaque(false);

        // Primary 4 summary cards.
        JPanel cardsRow = new JPanel(new GridLayout(1, 4, 12, 0));
        cardsRow.setOpaque(false);

        totalAttemptsValue = new JLabel("0");
        successfulLoginsValue = new JLabel("0");
        failedLoginsValue = new JLabel("0");
        totalAlertsValue = new JLabel("0");

        cardsRow.add(createStatCard("Total Login Attempts", totalAttemptsValue, PRIMARY_BLUE));
        cardsRow.add(createStatCard("Successful Logins", successfulLoginsValue, SUCCESS_COLOR));
        cardsRow.add(createStatCard("Failed Logins", failedLoginsValue, CRITICAL_COLOR));
        cardsRow.add(createStatCard("Total Security Alerts", totalAlertsValue, HIGH_COLOR));

        // Secondary breakdown strip for unique IPs, unique users, and severity counts.
        JPanel secondaryStrip = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 6));
        secondaryStrip.setBackground(CARD_BG);
        secondaryStrip.setBorder(BorderFactory.createLineBorder(BORDER_LIGHT));

        uniqueIpsValue = createInlineStatLabel("Unique IPs: 0", TEXT_PRIMARY);
        uniqueUsersValue = createInlineStatLabel("Unique Usernames: 0", TEXT_PRIMARY);
        criticalCountValue = createInlineStatLabel("Critical: 0", CRITICAL_COLOR);
        highCountValue = createInlineStatLabel("High: 0", HIGH_COLOR);
        mediumCountValue = createInlineStatLabel("Medium: 0", MEDIUM_COLOR);

        secondaryStrip.add(uniqueIpsValue);
        secondaryStrip.add(createDividerLabel());
        secondaryStrip.add(uniqueUsersValue);
        secondaryStrip.add(createDividerLabel());
        secondaryStrip.add(criticalCountValue);
        secondaryStrip.add(highCountValue);
        secondaryStrip.add(mediumCountValue);

        section.add(cardsRow, BorderLayout.NORTH);
        section.add(secondaryStrip, BorderLayout.SOUTH);
        return section;
    }

    private JPanel createStatCard(String title, JLabel valueLabel, Color accentColor) {
        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(CARD_BG);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_LIGHT),
                BorderFactory.createMatteBorder(0, 5, 0, 0, accentColor)
        ));

        JPanel inner = new JPanel();
        inner.setLayout(new BoxLayout(inner, BoxLayout.Y_AXIS));
        inner.setOpaque(false);
        inner.setBorder(new EmptyBorder(10, 14, 10, 14));

        JLabel titleLbl = new JLabel(title);
        titleLbl.setFont(new Font("SansSerif", Font.PLAIN, 12));
        titleLbl.setForeground(TEXT_MUTED);

        valueLabel.setFont(new Font("SansSerif", Font.BOLD, 24));
        valueLabel.setForeground(TEXT_PRIMARY);

        inner.add(titleLbl);
        inner.add(Box.createVerticalStrut(4));
        inner.add(valueLabel);

        card.add(inner, BorderLayout.CENTER);
        return card;
    }

    private JLabel createInlineStatLabel(String text, Color color) {
        JLabel label = new JLabel(text);
        label.setFont(new Font("SansSerif", Font.BOLD, 12));
        label.setForeground(color);
        return label;
    }

    private JLabel createDividerLabel() {
        JLabel divider = new JLabel("|");
        divider.setForeground(BORDER_LIGHT);
        return divider;
    }

    private JSplitPane createMainContentSplitPane() {
        JPanel leftPanel = createAlertsTablePanel();
        JPanel rightPanel = createAlertDetailsPanel();

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPanel, rightPanel);
        splitPane.setResizeWeight(0.62);
        splitPane.setDividerSize(8);
        splitPane.setBorder(null);
        splitPane.setOpaque(false);
        return splitPane;
    }

    private JPanel createAlertsTablePanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.setBackground(CARD_BG);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_LIGHT),
                new EmptyBorder(10, 12, 10, 12)
        ));

        // Header with title and severity filter.
        JPanel topRow = new JPanel(new BorderLayout(10, 0));
        topRow.setOpaque(false);

        JLabel sectionTitle = new JLabel("Security Alerts");
        sectionTitle.setFont(new Font("SansSerif", Font.BOLD, 15));
        sectionTitle.setForeground(TEXT_PRIMARY);

        JPanel filterPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        filterPanel.setOpaque(false);

        JLabel filterLabel = new JLabel("Severity Filter:");
        filterLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        filterLabel.setForeground(TEXT_MUTED);

        severityFilterCombo = new JComboBox<>(new String[] {
            FILTER_ALL, FILTER_CRITICAL, FILTER_HIGH_ABOVE, FILTER_MEDIUM_ABOVE
        });
        severityFilterCombo.setFont(new Font("SansSerif", Font.PLAIN, 12));

        filterPanel.add(filterLabel);
        filterPanel.add(severityFilterCombo);

        topRow.add(sectionTitle, BorderLayout.WEST);
        topRow.add(filterPanel, BorderLayout.EAST);

        // Alerts JTable.
        alertTableModel = new AlertTableModel();
        alertsTable = new JTable(alertTableModel);
        alertsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        alertsTable.setRowHeight(28);
        alertsTable.setFont(new Font("SansSerif", Font.PLAIN, 12));
        alertsTable.getTableHeader().setFont(new Font("SansSerif", Font.BOLD, 12));
        alertsTable.getTableHeader().setReorderingAllowed(false);
        alertsTable.setShowVerticalLines(false);
        alertsTable.setGridColor(new Color(226, 232, 240));

        // Configure column widths.
        alertsTable.getColumnModel().getColumn(0).setPreferredWidth(85);
        alertsTable.getColumnModel().getColumn(1).setPreferredWidth(185);
        alertsTable.getColumnModel().getColumn(2).setPreferredWidth(115);
        alertsTable.getColumnModel().getColumn(3).setPreferredWidth(115);
        alertsTable.getColumnModel().getColumn(4).setPreferredWidth(145);
        alertsTable.getColumnModel().getColumn(5).setPreferredWidth(260);

        alertsTable.getColumnModel().getColumn(0).setCellRenderer(new SeverityCellRenderer());

        JScrollPane scrollPane = new JScrollPane(alertsTable);
        scrollPane.setBorder(BorderFactory.createLineBorder(BORDER_LIGHT));

        tableStatusLabel = new JLabel();
        tableStatusLabel.setFont(new Font("SansSerif", Font.ITALIC, 12));
        tableStatusLabel.setForeground(TEXT_MUTED);

        panel.add(topRow, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);
        panel.add(tableStatusLabel, BorderLayout.SOUTH);
        return panel;
    }

    private JPanel createAlertDetailsPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 10));
        panel.setBackground(CARD_BG);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_LIGHT),
                new EmptyBorder(12, 14, 12, 14)
        ));
        panel.setPreferredSize(new Dimension(380, 320));

        // Top header with title and severity pill.
        JPanel headerRow = new JPanel(new BorderLayout(8, 0));
        headerRow.setOpaque(false);

        JLabel panelTitle = new JLabel("Alert Details");
        panelTitle.setFont(new Font("SansSerif", Font.BOLD, 15));
        panelTitle.setForeground(TEXT_PRIMARY);

        detailSeverityBadge = new JLabel("NO SELECTION", SwingConstants.CENTER);
        detailSeverityBadge.setFont(new Font("SansSerif", Font.BOLD, 11));
        detailSeverityBadge.setOpaque(true);
        detailSeverityBadge.setBorder(new EmptyBorder(4, 10, 4, 10));

        headerRow.add(panelTitle, BorderLayout.WEST);
        headerRow.add(detailSeverityBadge, BorderLayout.EAST);

        // Metadata grid.
        JPanel metaPanel = new JPanel(new GridBagLayout());
        metaPanel.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 0, 3, 8);
        gbc.anchor = GridBagConstraints.WEST;

        detailRuleValue = new JLabel("-");
        detailUserValue = new JLabel("-");
        detailIpValue = new JLabel("-");
        detailTimeValue = new JLabel("-");

        addMetaRow(metaPanel, gbc, 0, "Rule:", detailRuleValue);
        addMetaRow(metaPanel, gbc, 1, "Username:", detailUserValue);
        addMetaRow(metaPanel, gbc, 2, "Source IP:", detailIpValue);
        addMetaRow(metaPanel, gbc, 3, "Timestamp:", detailTimeValue);

        // Explanation and recommended action text areas.
        JPanel textSections = new JPanel(new GridLayout(2, 1, 0, 10));
        textSections.setOpaque(false);

        detailExplanationArea = createDetailTextArea(new Color(248, 250, 252));
        detailActionArea = createDetailTextArea(new Color(254, 249, 195));

        textSections.add(wrapTitledTextArea("Explanation", detailExplanationArea));
        textSections.add(wrapTitledTextArea("Recommended Action", detailActionArea));

        JPanel centerStack = new JPanel(new BorderLayout(0, 10));
        centerStack.setOpaque(false);
        centerStack.add(metaPanel, BorderLayout.NORTH);
        centerStack.add(textSections, BorderLayout.CENTER);

        panel.add(headerRow, BorderLayout.NORTH);
        panel.add(centerStack, BorderLayout.CENTER);
        return panel;
    }

    private void addMetaRow(JPanel container, GridBagConstraints gbc, int row, String labelText, JLabel valueLabel) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        JLabel label = new JLabel(labelText);
        label.setFont(new Font("SansSerif", Font.BOLD, 12));
        label.setForeground(TEXT_MUTED);
        container.add(label, gbc);

        gbc.gridx = 1;
        gbc.weightx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        valueLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        valueLabel.setForeground(TEXT_PRIMARY);
        container.add(valueLabel, gbc);
    }

    private JTextArea createDetailTextArea(Color bgColor) {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(new Font("SansSerif", Font.PLAIN, 12));
        area.setForeground(TEXT_PRIMARY);
        area.setBackground(bgColor);
        area.setBorder(new EmptyBorder(8, 10, 8, 10));
        return area;
    }

    private JPanel wrapTitledTextArea(String title, JTextArea area) {
        JPanel container = new JPanel(new BorderLayout(0, 4));
        container.setOpaque(false);

        JLabel titleLabel = new JLabel(title);
        titleLabel.setFont(new Font("SansSerif", Font.BOLD, 12));
        titleLabel.setForeground(TEXT_MUTED);

        JScrollPane scroll = new JScrollPane(area);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER_LIGHT));

        container.add(titleLabel, BorderLayout.NORTH);
        container.add(scroll, BorderLayout.CENTER);
        return container;
    }

    /**
     * Connects ActionListeners and table selection listeners to dashboard controls.
     */
    private void registerEventListeners() {
        loadButton.addActionListener(e -> handleLoadLogFile());
        simulateButton.addActionListener(e -> handleSimulateAttack());
        exportButton.addActionListener(e -> handleExportAlerts());
        clearButton.addActionListener(e -> handleClearDashboard());
        severityFilterCombo.addActionListener(e -> applySeverityFilter());

        alertsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int selectedRow = alertsTable.getSelectedRow();
                Alert selectedAlert = alertTableModel.getAlertAt(selectedRow);
                displayAlertDetails(selectedAlert);
            }
        });
    }

    private void handleLoadLogFile() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("Select Login Activity CSV File");
        fileChooser.setFileFilter(new FileNameExtensionFilter("CSV Log Files (*.csv)", "csv"));

        int choice = fileChooser.showOpenDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File selectedFile = fileChooser.getSelectedFile();
        try {
            List<LogEntry> parsedEntries = logParser.parseFile(selectedFile);
            loadEntriesAndAnalyze(parsedEntries, "File: " + selectedFile.getName());
        } catch (IOException | IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Unable to load log file:\n" + ex.getMessage(),
                    "CSV Load Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private void handleSimulateAttack() {
        List<LogEntry> simulatedEntries = logSimulator.generateSimulatedLogs();
        loadEntriesAndAnalyze(simulatedEntries, "Simulated Attack Dataset");
    }

    private void handleExportAlerts() {
        if (allAlerts.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "There are no security alerts to export. Load a log file or run a simulation first.",
                    "No Alerts to Export",
                    JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }

        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("Export Security Alerts to CSV");
        fileChooser.setSelectedFile(new File("logsentinel_alerts.csv"));
        fileChooser.setFileFilter(new FileNameExtensionFilter("CSV Files (*.csv)", "csv"));

        int choice = fileChooser.showSaveDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File targetFile = fileChooser.getSelectedFile();
        if (!targetFile.getName().toLowerCase().endsWith(".csv")) {
            targetFile = new File(targetFile.getParentFile(), targetFile.getName() + ".csv");
        }

        try {
            alertExporter.exportToCsv(allAlerts, targetFile);
            JOptionPane.showMessageDialog(
                    this,
                    "Successfully exported " + allAlerts.size() + " alert(s) to:\n" + targetFile.getAbsolutePath(),
                    "Export Successful",
                    JOptionPane.INFORMATION_MESSAGE
            );
        } catch (IOException | IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Failed to export alerts:\n" + ex.getMessage(),
                    "Export Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private void handleClearDashboard() {
        if (currentEntries.isEmpty() && allAlerts.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "The dashboard is already empty.",
                    "Clear Dashboard",
                    JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }

        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Clear all loaded login records, alerts, statistics, and chart data?",
                "Confirm Clear",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.QUESTION_MESSAGE
        );

        if (confirm != JOptionPane.YES_OPTION) {
            return;
        }

        currentEntries.clear();
        allAlerts.clear();
        currentSourceName = "";

        severityFilterCombo.setSelectedItem(FILTER_ALL);
        alertTableModel.clear();
        hourlyChartPanel.clear();
        resetSummaryCards();
        resetDetailsPanel();
        updateEmptyStateIndicators();
    }

    private void loadEntriesAndAnalyze(List<LogEntry> entries, String sourceLabel) {
        currentEntries.clear();
        currentEntries.addAll(entries);
        currentSourceName = sourceLabel;

        allAlerts.clear();
        allAlerts.addAll(logAnalyzer.analyze(currentEntries));

        updateSummaryCards();
        hourlyChartPanel.setHourlyData(logAnalyzer.getHourlyFailedCounts(currentEntries), true);
        applySeverityFilter();

        datasetStatusLabel.setText(sourceLabel + " (" + currentEntries.size() + " records)");

        // Auto-select the first alert for quick inspection, or reset details if none exist.
        if (alertTableModel.getRowCount() > 0) {
            alertsTable.setRowSelectionInterval(0, 0);
        } else {
            resetDetailsPanel();
        }
    }

    private void applySeverityFilter() {
        Severity minimumSeverity = getSelectedMinimumSeverity();
        List<Alert> filtered = logAnalyzer.filterAlerts(allAlerts, minimumSeverity);
        alertTableModel.setAlerts(filtered);

        if (currentEntries.isEmpty()) {
            tableStatusLabel.setText("Load a CSV log file or click 'Simulate Attack' to analyze login activity.");
        } else if (allAlerts.isEmpty()) {
            tableStatusLabel.setText("Analysis complete: No security alerts detected.");
        } else {
            tableStatusLabel.setText("Showing " + filtered.size() + " of " + allAlerts.size() + " alert(s).");
        }

        if (alertTableModel.getRowCount() > 0) {
            alertsTable.setRowSelectionInterval(0, 0);
        } else {
            resetDetailsPanel();
        }
    }

    private Severity getSelectedMinimumSeverity() {
        String selected = (String) severityFilterCombo.getSelectedItem();
        if (FILTER_CRITICAL.equals(selected)) {
            return Severity.CRITICAL;
        }
        if (FILTER_HIGH_ABOVE.equals(selected)) {
            return Severity.HIGH;
        }
        if (FILTER_MEDIUM_ABOVE.equals(selected)) {
            return Severity.MEDIUM;
        }
        return null;
    }

    private void updateSummaryCards() {
        long total = currentEntries.size();
        long success = logAnalyzer.countSuccessfulLogins(currentEntries);
        long failed = logAnalyzer.countFailedLogins(currentEntries);
        long totalAlerts = allAlerts.size();

        totalAttemptsValue.setText(String.valueOf(total));
        successfulLoginsValue.setText(String.valueOf(success));
        failedLoginsValue.setText(String.valueOf(failed));
        totalAlertsValue.setText(String.valueOf(totalAlerts));

        uniqueIpsValue.setText("Unique IPs: " + logAnalyzer.countUniqueIps(currentEntries));
        uniqueUsersValue.setText("Unique Usernames: " + logAnalyzer.countUniqueUsernames(currentEntries));
        criticalCountValue.setText("Critical: " + logAnalyzer.countAlertsBySeverity(allAlerts, Severity.CRITICAL));
        highCountValue.setText("High: " + logAnalyzer.countAlertsBySeverity(allAlerts, Severity.HIGH));
        mediumCountValue.setText("Medium: " + logAnalyzer.countAlertsBySeverity(allAlerts, Severity.MEDIUM));
    }

    private void resetSummaryCards() {
        totalAttemptsValue.setText("0");
        successfulLoginsValue.setText("0");
        failedLoginsValue.setText("0");
        totalAlertsValue.setText("0");

        uniqueIpsValue.setText("Unique IPs: 0");
        uniqueUsersValue.setText("Unique Usernames: 0");
        criticalCountValue.setText("Critical: 0");
        highCountValue.setText("High: 0");
        mediumCountValue.setText("Medium: 0");
    }

    private void displayAlertDetails(Alert alert) {
        if (alert == null) {
            resetDetailsPanel();
            return;
        }

        Color badgeBg = getSeverityColor(alert.getSeverity());
        detailSeverityBadge.setText(alert.getSeverity().getLabel().toUpperCase());
        detailSeverityBadge.setBackground(badgeBg);
        detailSeverityBadge.setForeground(Color.WHITE);

        detailRuleValue.setText(alert.getRuleName());
        detailUserValue.setText(alert.getUsername());
        detailIpValue.setText(alert.getSourceIp());
        detailTimeValue.setText(alert.getFormattedTimestamp());

        detailExplanationArea.setText(alert.getExplanation());
        detailExplanationArea.setCaretPosition(0);

        detailActionArea.setText(alert.getRecommendedAction());
        detailActionArea.setCaretPosition(0);
    }

    private void resetDetailsPanel() {
        detailSeverityBadge.setText("NO SELECTION");
        detailSeverityBadge.setBackground(new Color(226, 232, 240));
        detailSeverityBadge.setForeground(TEXT_MUTED);

        detailRuleValue.setText("-");
        detailUserValue.setText("-");
        detailIpValue.setText("-");
        detailTimeValue.setText("-");

        detailExplanationArea.setText("Select an alert row from the table to inspect its detailed explanation.");
        detailActionArea.setText("Recommended remediation steps will appear here when an alert is selected.");
    }

    private void updateEmptyStateIndicators() {
        datasetStatusLabel.setText(currentSourceName.isEmpty()
                ? "Ready - No log data loaded"
                : currentSourceName);
        tableStatusLabel.setText("Load a CSV log file or click 'Simulate Attack' to analyze login activity.");
    }

    private Color getSeverityColor(Severity severity) {
        if (severity == Severity.CRITICAL) {
            return CRITICAL_COLOR;
        }
        if (severity == Severity.HIGH) {
            return HIGH_COLOR;
        }
        return MEDIUM_COLOR;
    }

    /**
     * Custom table cell renderer that highlights each alert's severity with a distinct color badge.
     */
    private class SeverityCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                                                       boolean isSelected, boolean hasFocus,
                                                       int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column);

            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font("SansSerif", Font.BOLD, 11));

            if (value instanceof Severity) {
                Severity severity = (Severity) value;
                label.setText(severity.getLabel().toUpperCase());
                if (!isSelected) {
                    label.setBackground(getSeverityBackground(severity));
                    label.setForeground(getSeverityColor(severity));
                } else {
                    label.setForeground(Color.WHITE);
                }
            }
            return label;
        }

        private Color getSeverityBackground(Severity severity) {
            if (severity == Severity.CRITICAL) {
                return new Color(254, 226, 226);
            }
            if (severity == Severity.HIGH) {
                return new Color(255, 237, 213);
            }
            return new Color(254, 249, 195);
        }
    }
}
