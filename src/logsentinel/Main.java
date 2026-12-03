package logsentinel;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import logsentinel.ui.MainFrame;

/**
 * Application entry point for LogSentinel.
 * Configures the system look and feel and opens the Swing dashboard on the Event Dispatch Thread.
 */
public class Main {

    /**
     * Launches the LogSentinel Swing GUI safely on the Event Dispatch Thread.
     */
    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ex) {
            // Fall back to default Swing look and feel if system look and feel is unavailable
            System.err.println("Using default Swing look and feel: " + ex.getMessage());
        }

        // EVENT-DRIVEN: create and show Swing windows on the Event Dispatch Thread
        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame();
            frame.setVisible(true);
        });
    }
}
