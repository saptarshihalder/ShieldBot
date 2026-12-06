package org.shieldbot.mobile;

import android.content.Context;
import android.os.Environment;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

final class ModelStore {
    static final String FILE = "ShieldBot-AI-Model.zip";
    static final String DOWNLOAD = "https://github.com/saptarshihalder/shieldbot/releases/latest/download/" + FILE;
    static final List<String> NEEDED = Arrays.asList("tokenizer.bin", "onnx/embed_tokens_q4.onnx", "onnx/analyst_q4.onnx");
    private static final Set<String> KEEP = new HashSet<>(Arrays.asList("manifest.json", "LICENSE", "tokenizer.bin",
        "onnx/embed_tokens_q4.onnx", "onnx/analyst_q4.onnx"));
    private static final long ROOM = 720L << 20;
    private static final AtomicBoolean BUSY = new AtomicBoolean();

    interface Progress {
        void update(long done, long total);
    }

    private ModelStore() {
    }

    static File root(Context context) {
        return new File(context.getFilesDir(), "models/" + Analyst.PACK);
    }

    static boolean present(Context context) {
        File root = root(context);
        if (!new File(root, ".verified").isFile() || !new File(root, "manifest.json").isFile()) return false;
        for (String name : NEEDED) if (!new File(root, name).isFile()) return false;
        return true;
    }

    static File downloaded() {
        File file = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), FILE);
        return file.isFile() && file.canRead() ? file : null;
    }

    static void install(Context context, InputStream source, long total, Progress progress) throws IOException {
        if (!BUSY.compareAndSet(false, true)) throw new IOException("The AI model is already being installed");
        try {
            unpack(context, source, total, progress);
        } finally {
            BUSY.set(false);
        }
    }

    private static void unpack(Context context, InputStream source, long total, Progress progress) throws IOException {
        File models = new File(context.getFilesDir(), "models");
        File staging = new File(models, ".staging");
        delete(staging);
        if (!staging.mkdirs()) throw new IOException("Could not prepare the model folder");
        if (models.getUsableSpace() < ROOM) throw new IOException("About 700 MB of free space is needed for the AI model");
        Map<String, String> digests = new HashMap<>();
        try {
            Counter counter = new Counter(source, total, progress);
            try (ZipInputStream zip = new ZipInputStream(counter)) {
                ZipEntry entry;
                byte[] buffer = new byte[1 << 16];
                while ((entry = zip.getNextEntry()) != null) {
                    String name = entry.getName().replace('\\', '/');
                    if (name.startsWith(Analyst.PACK + "/")) name = name.substring(Analyst.PACK.length() + 1);
                    if (entry.isDirectory() || !KEEP.contains(name)) continue;
                    File target = new File(staging, name);
                    File parent = target.getParentFile();
                    if (parent != null && !parent.isDirectory() && !parent.mkdirs()) throw new IOException("Could not unpack " + name);
                    MessageDigest digest = sha256();
                    try (OutputStream output = new FileOutputStream(target)) {
                        int read;
                        while ((read = zip.read(buffer)) > 0) {
                            output.write(buffer, 0, read);
                            digest.update(buffer, 0, read);
                        }
                    }
                    digests.put(name, hex(digest.digest()));
                }
            }
            verify(staging, digests);
            File root = root(context);
            delete(root);
            if (!staging.renameTo(root)) throw new IOException("Could not move the AI model into place");
        } finally {
            delete(staging);
        }
    }

    static void remove(Context context) {
        delete(root(context));
    }

    private static void verify(File staging, Map<String, String> digests) throws IOException {
        File manifest = new File(staging, "manifest.json");
        if (!manifest.isFile()) throw new IOException("This file is not a ShieldBot model pack");
        try {
            JSONObject spec = new JSONObject(new String(Files.readAllBytes(manifest.toPath()), StandardCharsets.UTF_8));
            if (!Analyst.PACK.equals(spec.optString("name"))) throw new IOException("This model pack is for a different model");
            JSONObject files = spec.getJSONObject("files");
            for (String name : NEEDED) {
                String expected = files.optString(name, "");
                if (expected.isEmpty() || !expected.equalsIgnoreCase(digests.get(name))) {
                    throw new IOException(name + " is missing or does not match the model manifest");
                }
            }
        } catch (JSONException error) {
            throw new IOException("The model manifest is unreadable");
        }
        try (OutputStream stamp = new FileOutputStream(new File(staging, ".verified"))) {
            stamp.write(String.valueOf(System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8));
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        return out.toString();
    }

    private static void delete(File file) {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) delete(child);
        if (file.exists() && !file.delete()) file.deleteOnExit();
    }

    private static final class Counter extends FilterInputStream {
        private final long total;
        private final Progress progress;
        private long done;
        private long reported;

        Counter(InputStream source, long total, Progress progress) {
            super(source);
            this.total = total;
            this.progress = progress;
        }

        @Override public int read() throws IOException {
            int value = super.read();
            if (value >= 0) advance(1);
            return value;
        }

        @Override public int read(byte[] buffer, int offset, int length) throws IOException {
            int read = super.read(buffer, offset, length);
            if (read > 0) advance(read);
            return read;
        }

        private void advance(long count) {
            done += count;
            if (progress != null && done - reported >= (4L << 20)) {
                reported = done;
                progress.update(done, total);
            }
        }
    }
}
