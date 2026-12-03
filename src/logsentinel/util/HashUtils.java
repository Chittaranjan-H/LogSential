package logsentinel.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Computes SHA-256 hashes for demo login password verification.
 * Real systems use slow, salted password hashing (such as bcrypt or PBKDF2);
 * this demo uses plain SHA-256 only to keep the code simple and Java 8 compatible.
 */
public final class HashUtils {

    // Hexadecimal digits used to convert each byte into two lowercase characters
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    // Private constructor prevents instantiation of this utility class
    private HashUtils() {
    }

    /**
     * Computes the lowercase SHA-256 hex digest of the given text.
     *
     * @param input plain text input
     * @return 64-character lowercase hex string
     */
    public static String sha256(String input) {
        String text = input == null ? "" : input;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            return toHex(hashBytes);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is not available", ex);
        }
    }

    // Converts raw hash bytes to lowercase hex manually because Java 8 has no HexFormat
    private static String toHex(byte[] bytes) {
        StringBuilder builder = new StringBuilder(bytes.length * 2);
        for (int i = 0; i < bytes.length; i++) {
            int unsignedByte = bytes[i] & 0xFF;
            builder.append(HEX_CHARS[unsignedByte >>> 4]);
            builder.append(HEX_CHARS[unsignedByte & 0x0F]);
        }
        return builder.toString();
    }
}
