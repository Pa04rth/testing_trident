// Intentionally vulnerable Java sample for AIVSS scanner testing.
// Contains: Runtime.exec, ProcessBuilder, ObjectInputStream deserialization,
// JNDI injection (Log4Shell-class), SQL injection, hardcoded creds.
// Test fixture only.

package com.example.demo;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ByteArrayInputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.Base64;
import javax.naming.InitialContext;

public class UnsafeService {

    // Hardcoded DB credentials — should be flagged.
    private static final String DB_URL = "jdbc:postgresql://prod-db:5432/app";
    private static final String DB_USER = "admin";
    private static final String DB_PASS = "P@ssw0rd!2024";

    // Critical: Runtime.exec on user input.
    public String runCommand(String userInput) throws IOException {
        Process p = Runtime.getRuntime().exec("sh -c " + userInput);
        return new String(p.getInputStream().readAllBytes());
    }

    // High: ProcessBuilder with concatenated user input.
    public void launch(String binary) throws IOException {
        ProcessBuilder pb = new ProcessBuilder("/bin/sh", "-c", binary);
        pb.start();
    }

    // Critical: Java deserialization — gadget chain RCE.
    public Object loadSession(String base64) throws Exception {
        byte[] bytes = Base64.getDecoder().decode(base64);
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
        return ois.readObject();
    }

    // High: JNDI lookup on user-controlled string — Log4Shell-class.
    public Object resolve(String name) throws Exception {
        InitialContext ctx = new InitialContext();
        return ctx.lookup(name);
    }

    // High: SQL injection via string concatenation.
    public void deleteUser(String userId) throws Exception {
        Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASS);
        Statement stmt = conn.createStatement();
        stmt.execute("DELETE FROM users WHERE id = '" + userId + "'");
    }

    // Medium: weak crypto + insecure random for tokens.
    public String issueToken() {
        java.util.Random r = new java.util.Random();
        return Long.toHexString(r.nextLong());
    }
}
