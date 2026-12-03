package logsentinel.ui;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.swing.JPanel;

/**
 * Simple hand-drawn bar chart showing failed login counts across the 24 hours of a day (0 to 23).
 * Uses red bars for off-hours (00-04) and blue bars for normal hours (05-23).
 */
public class HourlyChartPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    // Number of hour buckets on the X axis
    private static final int HOURS_IN_DAY = 24;
    // Last hour included in the red off-hours window
    private static final int OFF_HOURS_END = 4;
    // Minimum Y-axis scale maximum so tiny counts stay readable
    private static final long MIN_SCALE_MAX = 5L;
    // Chart margins (top margin >= 36 px so bar labels never touch the title)
    private static final int LEFT_MARGIN = 45;
    private static final int RIGHT_MARGIN = 20;
    private static final int TOP_MARGIN = 40;
    private static final int BOTTOM_MARGIN = 26;

    private static final Color OFF_HOURS_BAR_COLOR = new Color(200, 45, 45);
    private static final Color NORMAL_BAR_COLOR = new Color(50, 110, 200);

    private Map<Integer, Long> failuresPerHour = new LinkedHashMap<Integer, Long>();

    /**
     * Creates an empty 24-hour bar chart panel with a simple white background.
     */
    public HourlyChartPanel() {
        setPreferredSize(new Dimension(780, 190));
        setBackground(Color.WHITE);
        clear();
    }

    /**
     * Updates the chart with new hourly failure counts and requests a repaint.
     *
     * @param counts map of hour (0..23) to failed login count
     */
    public void setFailuresPerHour(Map<Integer, Long> counts) {
        if (counts == null) {
            clear();
            return;
        }
        this.failuresPerHour = new LinkedHashMap<Integer, Long>(counts);
        repaint();
    }

    /**
     * Resets all 24 hour buckets to zero.
     */
    public void clear() {
        Map<Integer, Long> empty = new LinkedHashMap<Integer, Long>();
        for (int h = 0; h < HOURS_IN_DAY; h++) {
            empty.put(h, 0L);
        }
        this.failuresPerHour = empty;
        repaint();
    }

    /**
     * Draws axes, title, 24 bars, value labels above non-zero bars, and hour labels every 3 hours.
     */
    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g;

        int panelWidth = getWidth();
        int panelHeight = getHeight();
        int chartWidth = Math.max(100, panelWidth - LEFT_MARGIN - RIGHT_MARGIN);
        int chartHeight = Math.max(40, panelHeight - TOP_MARGIN - BOTTOM_MARGIN);
        int baselineY = TOP_MARGIN + chartHeight;

        // Draw chart title
        g2.setColor(Color.DARK_GRAY);
        g2.setFont(new Font("SansSerif", Font.BOLD, 12));
        g2.drawString("Failed Logins by Hour (Red = Off-hours 00-04, Blue = Normal)", LEFT_MARGIN, 20);

        // Compute scale maximum (at least 5)
        long maxCount = MIN_SCALE_MAX;
        for (int h = 0; h < HOURS_IN_DAY; h++) {
            long value = failuresPerHour.getOrDefault(h, 0L);
            if (value > maxCount) {
                maxCount = value;
            }
        }

        // Draw axes and Y-axis scale labels
        g2.setColor(Color.GRAY);
        g2.drawLine(LEFT_MARGIN, TOP_MARGIN, LEFT_MARGIN, baselineY);
        g2.drawLine(LEFT_MARGIN, baselineY, LEFT_MARGIN + chartWidth, baselineY);

        g2.setFont(new Font("SansSerif", Font.PLAIN, 11));
        g2.drawString(String.valueOf(maxCount), 10, TOP_MARGIN + 5);
        g2.drawString("0", 24, baselineY);

        // Draw 24 hourly bars
        int slotWidth = chartWidth / HOURS_IN_DAY;
        int barWidth = Math.max(6, slotWidth - 6);
        FontMetrics fm = g2.getFontMetrics();

        for (int hour = 0; hour < HOURS_IN_DAY; hour++) {
            long count = failuresPerHour.getOrDefault(hour, 0L);
            int barX = LEFT_MARGIN + hour * slotWidth + 3;
            int barHeight = (int) Math.round(((double) count / maxCount) * chartHeight);
            int barY = baselineY - barHeight;

            if (barHeight > 0) {
                g2.setColor(hour <= OFF_HOURS_END ? OFF_HOURS_BAR_COLOR : NORMAL_BAR_COLOR);
                g2.fillRect(barX, barY, barWidth, barHeight);

                // Value label above non-zero bar
                String countText = String.valueOf(count);
                int labelX = barX + (barWidth - fm.stringWidth(countText)) / 2;
                g2.setColor(Color.BLACK);
                g2.drawString(countText, labelX, barY - 4);
            }

            // Hour labels every 3 hours (0, 3, 6, 9, 12, 15, 18, 21)
            if (hour % 3 == 0) {
                String hourText = String.valueOf(hour);
                int hourX = barX + (barWidth - fm.stringWidth(hourText)) / 2;
                g2.setColor(Color.DARK_GRAY);
                g2.drawString(hourText, hourX, baselineY + 15);
            }
        }
    }
}
