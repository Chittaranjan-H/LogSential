package logsentinel.ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.GridLayout;
import java.io.File;
import java.io.IOException;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import logsentinel.test.SelfTestRunner;
import logsentinel.test.TestReport;
import logsentinel.test.TestResult;

/**
 * Simple modal dialog displaying self-test outcomes, detection metrics, and benchmark speed.
 * Allows the user to save the full text report to test-report.txt.
 */
public class TestResultsDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final TestReport report;

    /**
     * Builds and populates the modal test results dialog.
     *
     * @param owner  parent dashboard frame
     * @param report completed TestReport from SelfTestRunner.runAll()
     */
    public TestResultsDialog(Frame owner, TestReport report) {
        super(owner, "Self-Test Results", true);
        this.report = report;

        setSize(760, 480);
        setLocationRelativeTo(owner);
        buildLayout();
    }

    // Builds the results table in the center and the summary/metrics/buttons at the bottom
    private void buildLayout() {
        setLayout(new BorderLayout(8, 8));

        String[] columns = {"ID", "Test", "Result", "ms"};
        DefaultTableModel model = new DefaultTableModel(columns, 0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        for (TestResult result : report.getResults()) {
            model.addRow(new Object[]{
                    result.getId(),
                    result.getName(),
                    result.isPassed() ? "PASS" : "FAIL",
                    result.getDurationMs()
            });
        }

        JTable table = new JTable(model);
        table.setRowHeight(22);
        table.getColumnModel().getColumn(0).setPreferredWidth(60);
        table.getColumnModel().getColumn(1).setPreferredWidth(460);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(3).setPreferredWidth(60);
        table.getColumnModel().getColumn(2).setCellRenderer(new PassFailRenderer());

        add(new JScrollPane(table), BorderLayout.CENTER);

        JPanel southPanel = new JPanel(new BorderLayout(6, 6));
        southPanel.setBorder(BorderFactory.createEmptyBorder(4, 10, 10, 10));

        JPanel metricsPanel = new JPanel(new GridLayout(3, 1, 2, 2));
        JLabel summaryLabel = new JLabel(report.formatSummaryLine());
        summaryLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        String metricsText = report.getDetectionMetrics() == null
                ? ""
                : report.getDetectionMetrics().formatMetricsLine();
        JLabel metricsLabel = new JLabel(metricsText);
        JLabel perfLabel = new JLabel(report.formatPerformanceLine());

        metricsPanel.add(summaryLabel);
        metricsPanel.add(metricsLabel);
        metricsPanel.add(perfLabel);

        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        JButton saveButton = new JButton("Save report");
        JButton closeButton = new JButton("Close");

        // EVENT-DRIVEN: save test-report.txt or close the modal dialog
        saveButton.addActionListener(e -> saveReportFile());
        closeButton.addActionListener(e -> dispose());

        buttonPanel.add(saveButton);
        buttonPanel.add(closeButton);

        southPanel.add(metricsPanel, BorderLayout.CENTER);
        southPanel.add(buttonPanel, BorderLayout.SOUTH);
        add(southPanel, BorderLayout.SOUTH);
    }

    // Writes test-report.txt in the working directory and notifies the user
    private void saveReportFile() {
        File outFile = new File("test-report.txt");
        try {
            SelfTestRunner.writeReportFile(outFile, SelfTestRunner.formatReportText(report));
            JOptionPane.showMessageDialog(
                    this,
                    "Saved report to " + outFile.getAbsolutePath(),
                    "Report Saved",
                    JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Could not write report: " + ex.getMessage(),
                    "Save Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Renders PASS in green and FAIL in red inside the test results table.
     */
    private static class PassFailRenderer extends DefaultTableCellRenderer {

        private static final long serialVersionUID = 1L;
        private static final Color PASS_GREEN = new Color(0, 128, 0);
        private static final Color FAIL_RED = new Color(180, 0, 0);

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
            setHorizontalAlignment(CENTER);
            setFont(getFont().deriveFont(Font.BOLD));
            setForeground("PASS".equals(value) ? PASS_GREEN : FAIL_RED);
            return cell;
        }
    }
}
