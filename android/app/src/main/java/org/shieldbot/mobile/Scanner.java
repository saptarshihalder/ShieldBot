package org.shieldbot.mobile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

final class Scanner {
    static final int FILE_LIMIT = 8 * 1024 * 1024;
    interface Report {
        void finding(String title, String path);
    }

    private final Map<String, String> hashes = new HashMap<>();
    private final BooleanSupplier cancelled;
    private final Report report;
    final int version;
    long files;
    long members;
    long matches;
    long incomplete;

    Scanner(JSONObject pack, BooleanSupplier cancelled, Report report) throws Exception {
        this.cancelled = cancelled;
        this.report = report;
        version = pack.getInt("version");
        JSONArray rules = pack.getJSONArray("rules");
        for (int index = 0; index < rules.length(); index++) {
            JSONObject rule = rules.getJSONObject(index);
            if (rule.has("sha256")) {
                hashes.put(rule.getString("sha256"), rule.getString("id") + "\n" + rule.getString("source"));
            }
        }
    }

    void checkCancelled() {
        if (cancelled.getAsBoolean()) throw new CancellationException();
    }

    void gap(String path, String reason) {
        incomplete++;
        report.finding("Incomplete · " + reason, path);
    }

    void file(String path, InputStream source) throws IOException {
        files++;
        inspect(path, read(source, FILE_LIMIT), 0, new Budget());
    }

    private byte[] read(InputStream source, int limit) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[32768];
        while (true) {
            checkCancelled();
            int requested = Math.min(buffer.length, limit - output.size() + 1);
            int count = source.read(buffer, 0, requested);
            if (count == -1) return output.toByteArray();
            if (output.size() + count > limit) throw new IOException("size limit exceeded");
            output.write(buffer, 0, count);
        }
    }

    private void inspect(String name, byte[] bytes, int depth, Budget budget) {
        checkCancelled();
        String rule = hashes.get(digest(bytes));
        if (rule != null) {
            matches++;
            report.finding("Signature match", name + "\n" + rule);
        }
        boolean zip = bytes.length >= 4 && bytes[0] == 'P' && bytes[1] == 'K' &&
            ((bytes[2] == 3 && bytes[3] == 4) || (bytes[2] == 5 && bytes[3] == 6));
        if (!zip) {
            if (name.toLowerCase(Locale.ROOT).endsWith(".zip")) gap(name, "unrecognized ZIP header");
            return;
        }
        if (depth == 2) {
            gap(name, "ZIP nesting limit");
            return;
        }
        try (ZipInputStream archive = new ZipInputStream(new ByteArrayInputStream(bytes))) {
            ZipEntry entry;
            while ((entry = archive.getNextEntry()) != null) {
                checkCancelled();
                if (budget.entries-- == 0) throw new IOException("ZIP entry limit");
                String member = name + " › " + entry.getName();
                byte[] content = read(archive, Math.min(FILE_LIMIT, budget.expanded));
                budget.expanded -= content.length;
                if (!entry.isDirectory()) {
                    members++;
                    inspect(member, content, depth + 1, budget);
                }
                archive.closeEntry();
            }
            if (bytes[2] == 3 && budget.entries == 1024) throw new IOException("invalid ZIP entries");
        } catch (IOException | IllegalArgumentException error) {
            gap(name, error.getMessage() == null ? "unreadable ZIP" : error.getMessage());
        }
    }

    private static String digest(byte[] bytes) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder hex = new StringBuilder(64);
            for (byte value : hash) {
                hex.append(Character.forDigit((value >>> 4) & 15, 16));
                hex.append(Character.forDigit(value & 15, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException error) {
            throw new AssertionError(error);
        }
    }

    private static final class Budget {
        int expanded = 32 * 1024 * 1024;
        int entries = 1024;
    }
}
