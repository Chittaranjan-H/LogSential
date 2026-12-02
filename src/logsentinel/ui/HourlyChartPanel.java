package logsentinel.ui;

import javax.swing.BorderFactory;
import javax.swing.JPanel;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.util.Map;

/**
 * Custom Swing panel that renders a 24-hour bar chart of failed login attempts
 * using standard Java Graphics2D (no external charting libraries).
 */
public class HourlyChartPanel extends JPanel {

    private static final Color PANEL_BG = Color.WHITE;
    private static final Color GRID_COLOR = new Color(226, 232, 240);
    private static final Color AXIS_COLOR = new Color(100, 116, 139);
    private static final Color BAR_COLOR = new Color(220, 38, 38);
    private static final Color BAR_BORDER_COLOR = new Color(185, 28, 28);
    private static final Color MUTED_TEXT = new Color(100, 116, 139);
    private static final Color TITLE_COLOR = new Color(15, 23, 42);

    private final long[] hourlyCounts = new long[24];
    private boolean hasData = false;

    public HourlyChartPanel() {
        setBackground(PANEL_BG);
        setPreferredSize(new Dimension(800, 195));
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(203, 213, 225)),
                BorderFactory.createEmptyBorder(10, 14, 10, 14)
        ));
    }

    /**
     * Updates the chart with hourly failed login counts and triggers a repaint.
     */
    public void setHourlyData(Map<Integer, Long> countsByHour, boolean dataLoaded) {
        for (int hour = 0; hour < 24; hour++) {
            hourlyCounts[hour] = (countsByHour != null) ? countsByHour.getOrDefault(hour, 0L) : 0L;
        }
        this.hasData = dataLoaded;
        repaint();
    }

    public void clear() {
        for (int hour = 0; hour < 24; hour++) {
            hourlyCounts[hour] = 0L;
        }
        this.hasData = false;
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

            int width = getWidth();
            int height = getHeight();

            // Draw chart title.
            g2.setFont(new Font("SansSerif", Font.BOLD, 13));
            g2.setColor(TITLE_COLOR);
            g2.drawString("Failed Login Activity by Hour (00:00 - 23:59)", 16, 24);

            long maxCount = findMaxCount();
            if (!hasData || maxCount == 0) {
                drawEmptyState(g2, width, height);
                return;
            }

            int leftPad = 56;
            int rightPad = 24;
            int topPad = 38;
            int bottomPad = 34;

            int chartWidth = Math.max(100, width - leftPad - rightPad);
            int chartHeight = Math.max(60, height - topPad - bottomPad);
            int baselineY = topPad + chartHeight;

            // Compute clean integer Y-axis upper bound and grid intervals.
            int gridSteps = 4;
            long yMax = Math.max(gridSteps, ((maxCount + gridSteps - 1) / gridSteps) * gridSteps);

            g2.setFont(new Font("SansSerif", Font.PLAIN, 10));
            FontMetrics fm = g2.getFontMetrics();

            // Draw horizontal grid lines and Y-axis tick values.
            for (int step = 0; step <= gridSteps; step++) {
                long value = (yMax * step) / gridSteps;
                int y = baselineY - (int) ((chartHeight * step) / (double) gridSteps);

                g2.setColor(GRID_COLOR);
                g2.setStroke(new BasicStroke(1f));
                g2.drawLine(leftPad, y, leftPad + chartWidth, y);

                String label = String.valueOf(value);
                g2.setColor(AXIS_COLOR);
                g2.drawString(label, leftPad - fm.stringWidth(label) - 8, y + (fm.getAscent() / 2) - 1);
            }

            // Draw axes.
            g2.setColor(AXIS_COLOR);
            g2.drawLine(leftPad, topPad, leftPad, baselineY);
            g2.drawLine(leftPad, baselineY, leftPad + chartWidth, baselineY);

            // Draw Y-axis title.
            g2.setFont(new Font("SansSerif", Font.PLAIN, 10));
            g2.drawString("Failures", 10, topPad + 10);

            // Draw bars for hours 00 to 23.
            double slotWidth = chartWidth / 24.0;
            int barWidth = Math.max(8, (int) (slotWidth * 0.62));

            for (int hour = 0; hour < 24; hour++) {
                int slotX = leftPad + (int) Math.round(hour * slotWidth);
                int barX = slotX + (int) Math.round((slotWidth - barWidth) / 2.0);

                long count = hourlyCounts[hour];
                if (count > 0) {
                    int barHeight = Math.max(3, (int) Math.round((count / (double) yMax) * chartHeight));
                    int barY = baselineY - barHeight;

                    g2.setColor(BAR_COLOR);
                    g2.fillRoundRect(barX, barY, barWidth, barHeight, 4, 4);
                    g2.setColor(BAR_BORDER_COLOR);
                    g2.drawRoundRect(barX, barY, barWidth, barHeight, 4, 4);

                    String countLabel = String.valueOf(count);
                    g2.setColor(TITLE_COLOR);
                    g2.setFont(new Font("SansSerif", Font.BOLD, 10));
                    FontMetrics countFm = g2.getFontMetrics();
                    int textX = barX + (barWidth - countFm.stringWidth(countLabel)) / 2;
                    g2.drawString(countLabel, textX, Math.max(topPad - 2, barY - 4));
                }

                // Draw hour label below the X-axis.
                String hourLabel = String.format("%02d", hour);
                g2.setColor(AXIS_COLOR);
                g2.setFont(new Font("SansSerif", Font.PLAIN, 10));
                int labelX = slotX + (int) Math.round((slotWidth - fm.stringWidth(hourLabel)) / 2.0);
                g2.drawString(hourLabel, labelX, baselineY + 15);
            }

            // Draw X-axis caption.
            g2.setColor(AXIS_COLOR);
            g2.setFont(new Font("SansSerif", Font.PLAIN, 10));
            String xAxisCaption = "Hour of Day";
            g2.drawString(xAxisCaption, leftPad + (chartWidth - fm.stringWidth(xAxisCaption)) / 2, height - 6);
        } finally {
            g2.dispose();
        }
    }

    private long findMaxCount() {
        long max = 0;
        for (long count : hourlyCounts) {
            if (count > max) {
                max = count;
            }
        }
        return max;
    }

    private void drawEmptyState(Graphics2D g2, int width, int height) {
        String message = hasData
                ? "No failed login attempts recorded in the current dataset."
                : "No failed login data to display. Load a CSV log file or run Simulate Attack.";
        g2.setFont(new Font("SansSerif", Font.PLAIN, 13));
        g2.setColor(MUTED_TEXT);
        FontMetrics fm = g2.getFontMetrics();
        int x = Math.max(16, (width - fm.stringWidth(message)) / 2);
        int y = (height / 2) + 8;
        g2.drawString(message, x, y);
    }
}
