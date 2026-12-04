package org.shieldbot.mobile;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

final class Journal {
    private static final String ALIAS = "shieldbot-journal";
    private static Journal instance;
    private final File file;
    private String last = "";
    private long sequence;

    private Journal(Context context) {
        file = new File(context.getFilesDir(), "journal.jsonl");
        List<String> lines = lines();
        if (!lines.isEmpty()) {
            try {
                JSONObject tail = new JSONObject(lines.get(lines.size() - 1));
                last = tail.getString("hash");
                sequence = tail.getLong("seq");
            } catch (Exception ignored) {
                sequence = lines.size();
            }
        }
    }

    static synchronized Journal get(Context context) {
        if (instance == null) instance = new Journal(context.getApplicationContext());
        return instance;
    }

    synchronized JSONObject record(String action, Object... details) {
        try {
            JSONObject entry = new JSONObject();
            entry.put("seq", ++sequence);
            entry.put("time", System.currentTimeMillis());
            entry.put("action", action);
            for (int i = 0; i + 1 < details.length; i += 2) entry.put(String.valueOf(details[i]), details[i + 1]);
            entry.put("prev", last);
            entry.put("hash", sign(entry.toString()));
            last = entry.getString("hash");
            rotate();
            try (FileOutputStream out = new FileOutputStream(file, true)) {
                out.write((entry + "\n").getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
            }
            return entry;
        } catch (Exception error) {
            return null;
        }
    }

    synchronized List<JSONObject> entries(int limit) {
        List<String> lines = lines();
        List<JSONObject> result = new ArrayList<>();
        for (int i = lines.size() - 1; i >= 0 && result.size() < limit; i--) {
            try {
                result.add(new JSONObject(lines.get(i)));
            } catch (Exception ignored) {
            }
        }
        return result;
    }

    synchronized long verify() {
        String previous = null;
        long index = 0;
        for (String line : lines()) {
            index++;
            try {
                JSONObject entry = new JSONObject(line);
                String hash = entry.getString("hash");
                if (previous != null && !previous.equals(entry.getString("prev"))) return index;
                JSONObject body = new JSONObject();
                for (Iterator<String> keys = entry.keys(); keys.hasNext(); ) {
                    String key = keys.next();
                    if (!key.equals("hash")) body.put(key, entry.get(key));
                }
                if (!hash.equals(sign(body.toString()))) return index;
                previous = hash;
            } catch (Exception error) {
                return index;
            }
        }
        return 0;
    }

    private void rotate() throws IOException {
        if (file.length() < 2 * 1024 * 1024) return;
        File old = new File(file.getParentFile(), "journal.1.jsonl");
        Files.deleteIfExists(old.toPath());
        if (!file.renameTo(old)) throw new IOException("rotate failed");
    }

    private List<String> lines() {
        try {
            return file.exists() ? Files.readAllLines(file.toPath(), StandardCharsets.UTF_8) : Collections.emptyList();
        } catch (IOException error) {
            return Collections.emptyList();
        }
    }

    private static String sign(String text) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key());
        return Scanner.hex(mac.doFinal(text.getBytes(StandardCharsets.UTF_8)));
    }

    private static SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY).build());
            return generator.generateKey();
        }
        return (SecretKey) store.getKey(ALIAS, null);
    }
}
