package logsentinel.service;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import logsentinel.model.LogEntry;
import logsentinel.util.HashUtils;

/**
 * Fake account store used exclusively by the Demo Login window to generate live login events.
 * Passwords are stored only as SHA-256 hashes; no real system authentication is performed.
 */
public class DemoAccountService {

    private final Map<String, String> passwordHashesByUser = new HashMap<String, String>();

    /**
     * Initializes the three hardcoded demo accounts using SHA-256 password digests.
     */
    public DemoAccountService() {
        // Store SHA-256 digests instead of plain-text passwords
        passwordHashesByUser.put("admin", HashUtils.sha256("demo123"));
        passwordHashesByUser.put("alice", HashUtils.sha256("alice123"));
        passwordHashesByUser.put("bob", HashUtils.sha256("bob123"));
    }

    /**
     * Checks whether the username and password match one of the fake demo accounts.
     * Unknown usernames return false just like wrong passwords.
     *
     * @param username entered username
     * @param password entered plain-text password
     * @return true if username exists and SHA-256 hash matches
     */
    public boolean authenticate(String username, String password) {
        if (username == null || username.trim().isEmpty() || password == null) {
            return false;
        }
        String storedHash = passwordHashesByUser.get(username.trim());
        if (storedHash == null) {
            return false;
        }
        String candidateHash = HashUtils.sha256(password);
        return storedHash.equals(candidateHash);
    }

    /**
     * Validates username, checks credentials, and records the attempt in LiveLogStore.
     * Empty usernames are rejected and never recorded in the store.
     *
     * @param username entered username
     * @param password entered password
     * @param ip       selected source IP address
     * @param store    shared LiveLogStore
     * @return true if authentication succeeded, false otherwise
     */
    public boolean attemptLogin(String username, String password, String ip, LiveLogStore store) {
        if (username == null || username.trim().isEmpty()) {
            return false;
        }
        String cleanUser = username.trim();
        boolean success = authenticate(cleanUser, password);
        if (store != null) {
            store.add(new LogEntry(LocalDateTime.now(), cleanUser, ip, success));
        }
        return success;
    }
}
