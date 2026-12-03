package logsentinel.model;

import java.time.LocalDateTime;

/**
 * Immutable representation of one login attempt parsed from a log file or live demo login.
 * Stores the timestamp, username, source IP address, and whether the login succeeded.
 */
// OOP: encapsulation using private final fields and read-only getters
public final class LogEntry {

    private final LocalDateTime timestamp;
    private final String username;
    private final String ip;
    private final boolean success;

    /**
     * Creates an immutable login entry record.
     *
     * @param timestamp time of the login attempt
     * @param username  account name used
     * @param ip        IPv4 source address
     * @param success   true for a successful login, false for a failed login
     */
    public LogEntry(LocalDateTime timestamp, String username, String ip, boolean success) {
        this.timestamp = timestamp;
        this.username = username;
        this.ip = ip;
        this.success = success;
    }

    /**
     * Returns the timestamp when the login attempt happened.
     *
     * @return login timestamp
     */
    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    /**
     * Returns the username supplied during the login attempt.
     *
     * @return username
     */
    public String getUsername() {
        return username;
    }

    /**
     * Returns the IPv4 address from which the attempt originated.
     *
     * @return IPv4 address string
     */
    public String getIp() {
        return ip;
    }

    /**
     * Indicates whether the login attempt succeeded.
     *
     * @return true if successful, false if failed
     */
    public boolean isSuccess() {
        return success;
    }
}
