package org.shieldbot.mobile;

import android.content.Context;
import android.os.Environment;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class Vault {
    private static final String ALIAS = "shieldbot-vault";
    private static final int CHUNK = 1024 * 1024;
    private static Vault instance;
    private final File directory;
    private final Journal journal;
    private final Definitions definitions;

    private Vault(Context context) throws Exception {
        directory = new File(context.getFilesDir(), "vault");
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("vault unavailable");
        journal = Journal.get(context);
        definitions = Definitions.get(context);
    }

    static synchronized Vault get(Context context) throws Exception {
        if (instance == null) instance = new Vault(context.getApplicationContext());
        return instance;
    }

    synchronized String isolate(File source, Scanner.Verdict verdict) throws Exception {
        String id = UUID.randomUUID().toString().replace("-", "");
        File blob = new File(directory, id + ".bin");
        MessageDigest digest = Scanner.sha256();
        long size = 0;
        SecretKey key = key();
        try (InputStream in = new FileInputStream(source);
             DataOutputStream out = new DataOutputStream(new FileOutputStream(blob))) {
            byte[] buffer = new byte[CHUNK];
            byte[] next = new byte[CHUNK];
            int count = fill(in, buffer);
            int index = 0;
            while (true) {
                int ahead = count == CHUNK ? fill(in, next) : 0;
                boolean last = ahead <= 0;
                if (count > 0) digest.update(buffer, 0, count);
                size += Math.max(count, 0);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key);
                cipher.updateAAD(aad(id, index, last));
                byte[] sealed = cipher.doFinal(buffer, 0, Math.max(count, 0));
                byte[] iv = cipher.getIV();
                out.writeByte(iv.length);
                out.write(iv);
                out.writeInt(sealed.length);
                out.write(sealed);
                if (last) break;
                byte[] swap = buffer;
                buffer = next;
                next = swap;
                count = ahead;
                index++;
            }
            out.flush();
        }
        String sha = Scanner.hex(digest.digest());
        JSONObject record = new JSONObject();
        record.put("id", id);
        record.put("path", source.getAbsolutePath());
        record.put("sha256", sha);
        record.put("size", size);
        record.put("time", System.currentTimeMillis());
        record.put("status", "quarantined");
        record.put("label", verdict.label());
        record.put("signature", verdict.signature == null ? JSONObject.NULL : verdict.signature);
        record.put("reasons", new JSONArray(verdict.reasons));
        record.put("score", verdict.score);
        write(record);
        if (!source.delete()) {
            Files.deleteIfExists(blob.toPath());
            new File(directory, id + ".json").delete();
            throw new IOException("ShieldBot could not move this file. Grant all-files access and try again.");
        }
        journal.record("quarantine", "path", source.getAbsolutePath(), "sha256", sha,
            "signature", verdict.signature == null ? JSONObject.NULL : verdict.signature, "reason", verdict.explain());
        return id;
    }

    synchronized String restore(String id) throws Exception {
        JSONObject record = read(id);
        if (!"quarantined".equals(record.getString("status"))) throw new IOException("This item is no longer in quarantine.");
        File target = new File(record.getString("path"));
        File parent = target.getParentFile();
        if (target.exists() || parent == null || !parent.canWrite()) {
            File restored = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "Restored");
            restored.mkdirs();
            target = new File(restored, target.getName());
            for (int n = 1; target.exists(); n++) target = new File(restored, n + "-" + new File(record.getString("path")).getName());
        }
        File temp = new File(target.getParentFile(), "." + target.getName() + ".restoring");
        MessageDigest digest = Scanner.sha256();
        definitions.allow(record.getString("sha256"), "Restored " + target.getName());
        try (OutputStream out = new FileOutputStream(temp)) {
            open(id, (bytes) -> {
                digest.update(bytes);
                out.write(bytes);
            });
        } catch (Exception error) {
            temp.delete();
            definitions.revoke(record.getString("sha256"));
            throw error;
        }
        if (!Scanner.hex(digest.digest()).equals(record.getString("sha256"))) {
            temp.delete();
            definitions.revoke(record.getString("sha256"));
            throw new IOException("The quarantined copy failed its integrity check.");
        }
        if (!temp.renameTo(target)) {
            temp.delete();
            definitions.revoke(record.getString("sha256"));
            throw new IOException("Could not write the restored file.");
        }
        new File(directory, id + ".bin").delete();
        record.put("status", "restored");
        record.put("restored_to", target.getAbsolutePath());
        write(record);
        journal.record("restore", "path", target.getAbsolutePath(), "sha256", record.getString("sha256"));
        return target.getAbsolutePath();
    }

    synchronized void delete(String id) throws Exception {
        JSONObject record = read(id);
        new File(directory, id + ".bin").delete();
        record.put("status", "deleted");
        write(record);
        journal.record("delete", "path", record.getString("path"), "sha256", record.getString("sha256"));
    }

    synchronized List<JSONObject> list(boolean all) {
        List<JSONObject> items = new ArrayList<>();
        File[] files = directory.listFiles((dir, name) -> name.endsWith(".json"));
        if (files == null) return items;
        for (File file : files) {
            try {
                JSONObject record = new JSONObject(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
                if (all || "quarantined".equals(record.optString("status"))) items.add(record);
            } catch (Exception ignored) {
            }
        }
        items.sort((a, b) -> Long.compare(b.optLong("time"), a.optLong("time")));
        return items;
    }

    int count() {
        return list(false).size();
    }

    private interface Sink {
        void accept(byte[] bytes) throws IOException;
    }

    private void open(String id, Sink sink) throws Exception {
        SecretKey key = key();
        try (DataInputStream in = new DataInputStream(new FileInputStream(new File(directory, id + ".bin")))) {
            int index = 0;
            boolean done = false;
            while (!done) {
                int ivLength;
                try {
                    ivLength = in.readUnsignedByte();
                } catch (EOFException end) {
                    throw new IOException("The quarantined copy is truncated.");
                }
                byte[] iv = new byte[ivLength];
                in.readFully(iv);
                int length = in.readInt();
                if (length < 16 || length > CHUNK + 16) throw new IOException("The quarantined copy is damaged.");
                byte[] sealed = new byte[length];
                in.readFully(sealed);
                boolean last = in.available() == 0;
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
                cipher.updateAAD(aad(id, index, last));
                sink.accept(cipher.doFinal(sealed));
                done = last;
                index++;
            }
        }
    }

    private static int fill(InputStream in, byte[] buffer) throws IOException {
        int total = 0;
        while (total < buffer.length) {
            int count = in.read(buffer, total, buffer.length - total);
            if (count == -1) return total == 0 ? -1 : total;
            total += count;
        }
        return total;
    }

    private static byte[] aad(String id, int index, boolean last) {
        byte[] name = id.getBytes(StandardCharsets.US_ASCII);
        return ByteBuffer.allocate(name.length + 5).put(name).putInt(index).put((byte) (last ? 1 : 0)).array();
    }

    private JSONObject read(String id) throws Exception {
        if (!id.matches("[0-9a-f]{32}")) throw new IOException("Unknown item.");
        File file = new File(directory, id + ".json");
        return new JSONObject(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
    }

    private void write(JSONObject record) throws Exception {
        File file = new File(directory, record.getString("id") + ".json");
        File temp = new File(directory, record.getString("id") + ".tmp");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(record.toString().getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        if (!temp.renameTo(file)) throw new IOException("Could not save quarantine record.");
    }

    private static SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
            return generator.generateKey();
        }
        return (SecretKey) store.getKey(ALIAS, null);
    }
}
