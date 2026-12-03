package org.shieldbot.mobile;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public final class MainActivity extends Activity {
    private static final int PICK = 10;
    private static final int ALL_FILES = 11;
    private static final int LEGACY = 12;
    private static final int RED = Color.rgb(255, 70, 64);
    private static final int MUTED = Color.rgb(168, 165, 165);
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private boolean busy;
    private int shown;
    private long lastProgress;
    private TextView status;
    private TextView totals;
    private LinearLayout activity;
    private Button picker;
    private Button full;
    private Button stop;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(Color.rgb(13, 13, 14));
        getWindow().setNavigationBarColor(Color.rgb(13, 13, 14));
        ScrollView page = new ScrollView(this);
        page.setBackgroundColor(Color.rgb(13, 13, 14));
        page.setClipToPadding(false);
        page.setPadding(dp(20), dp(16), dp(20), dp(24));
        if (Build.VERSION.SDK_INT >= 30) {
            page.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars());
                view.setPadding(dp(20) + bars.left, dp(16) + bars.top, dp(20) + bars.right, dp(24) + bars.bottom);
                return insets;
            });
        }
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        page.addView(body);
        setContentView(page);

        label(body, "▪ SHIELDBOT", 18, RED, true);
        LinearLayout hero = panel(body);
        label(hero, "FILE", 39, Color.WHITE, true);
        label(hero, "PROTECTION.", 39, RED, true);
        label(hero, "Scan files for known threats. Your files stay on this device.", 16, MUTED, false);
        picker = button(hero, "Choose a file", true, view -> chooseFile());
        full = button(hero, "Full scan", false, view -> confirmFullScan());
        stop = button(hero, "Cancel scan", false, view -> {
            cancelled.set(true);
            stop.setEnabled(false);
            status.setText("Cancelling…");
        });

        LinearLayout results = panel(body);
        label(results, "SCAN SUMMARY", 16, Color.WHITE, true);
        status = label(results, "Ready", 16, MUTED, false);
        totals = label(results, "0 files · 0 matches", 18, Color.WHITE, true);
        activity = panel(body);
        label(activity, "FINDINGS", 16, Color.WHITE, true);
        label(activity, "Matches and files that could not be fully inspected appear here.", 15, MUTED, false);
        stop.setVisibility(View.GONE);
    }

    private void chooseFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(intent, PICK);
    }

    private void confirmFullScan() {
        new AlertDialog.Builder(this)
            .setTitle("Full scan")
            .setMessage("Scan readable files in shared storage and on mounted SD cards. Android protects other apps' private data.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Start scan", (dialog, choice) -> requestAccess())
            .show();
    }

    private void requestAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            if (Environment.isExternalStorageManager()) {
                start(this::scanStorage);
            } else {
                Intent settings = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:" + getPackageName()));
                try {
                    startActivityForResult(settings, ALL_FILES);
                } catch (android.content.ActivityNotFoundException error) {
                    status.setText("Enable all-files access in Android settings, then try again.");
                }
            }
        } else if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED) {
            start(this::scanStorage);
        } else {
            requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, LEGACY);
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code == ALL_FILES && Build.VERSION.SDK_INT >= 30) {
            if (Environment.isExternalStorageManager()) start(this::scanStorage);
            else status.setText("All-files access is required for a full scan.");
        }
        if (code == PICK && result == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            start(scanner -> {
                try (InputStream stream = getContentResolver().openInputStream(uri)) {
                    if (stream == null) throw new IOException();
                    scanner.file(uri.toString(), stream);
                } catch (IOException | SecurityException error) {
                    scanner.gap(uri.toString(), "file unavailable or exceeds 8 MiB");
                }
            });
        }
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code == LEGACY && results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            start(this::scanStorage);
        } else if (code == LEGACY) {
            status.setText("Storage access is required for a full scan.");
        }
    }

    private void scanStorage(Scanner scanner) {
        Set<Path> roots = new LinkedHashSet<>();
        roots.add(Environment.getExternalStorageDirectory().toPath());
        if (Build.VERSION.SDK_INT >= 30) {
            StorageManager manager = getSystemService(StorageManager.class);
            for (StorageVolume volume : manager.getStorageVolumes()) {
                File directory = volume.getDirectory();
                if (!volume.isPrimary() && directory != null) roots.add(directory.toPath());
            }
        }
        for (Path root : roots) {
            try {
                Files.walkFileTree(root, java.util.Collections.emptySet(), 64, new SimpleFileVisitor<Path>() {
                    @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                        scanner.checkCancelled();
                        if (attrs.isDirectory()) scanner.gap(file.toString(), "directory depth limit");
                        if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;
                        try (InputStream stream = Channels.newInputStream(Files.newByteChannel(file,
                                StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
                            scanner.file(file.toString(), stream);
                        } catch (IOException | SecurityException error) {
                            String reason = error.getMessage();
                            scanner.gap(file.toString(), reason == null ? "file unavailable" : reason);
                        }
                        long now = android.os.SystemClock.elapsedRealtime();
                        if (now - lastProgress >= 350) {
                            lastProgress = now;
                            updateTotals(scanner);
                        }
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult preVisitDirectory(Path path, BasicFileAttributes attrs) {
                        scanner.checkCancelled();
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult visitFileFailed(Path path, IOException error) {
                        scanner.checkCancelled();
                        scanner.gap(path.toString(), "cannot read");
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult postVisitDirectory(Path path, IOException error) {
                        if (error != null) scanner.gap(path.toString(), "directory could not be fully read");
                        return FileVisitResult.CONTINUE;
                    }
                });
            } catch (IOException | SecurityException error) {
                scanner.gap(root.toString(), "storage unavailable");
            }
        }
    }

    private void start(Consumer<Scanner> work) {
        if (busy) return;
        busy = true;
        shown = 0;
        lastProgress = 0;
        cancelled.set(false);
        picker.setEnabled(false);
        full.setEnabled(false);
        stop.setVisibility(View.VISIBLE);
        stop.setEnabled(true);
        status.setText("Scanning…");
        totals.setText("0 files · 0 matches");
        while (activity.getChildCount() > 2) activity.removeViewAt(2);
        worker.submit(() -> {
            String message = "Scan completed";
            Scanner scanner = null;
            try (InputStream pack = getAssets().open("baseline.json")) {
                java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
                byte[] buffer = new byte[8192];
                int count;
                while ((count = pack.read(buffer)) != -1) bytes.write(buffer, 0, count);
                scanner = new Scanner(new JSONObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8)),
                    cancelled::get, (title, detail) -> {
                        if (shown++ < 100) runOnUiThread(() -> {
                            if (!isDestroyed()) {
                                label(activity, title, 15, RED, true);
                                label(activity, detail, 13, MUTED, false);
                            }
                        });
                    });
                work.accept(scanner);
            } catch (CancellationException error) {
                message = "Scan cancelled";
            } catch (Exception error) {
                message = "Scan failed";
            }
            if (scanner != null) updateTotals(scanner);
            String result = message;
            boolean limited = shown > 100;
            runOnUiThread(() -> {
                if (isDestroyed()) return;
                if (limited) label(activity, "Showing the first 100 findings.", 14, MUTED, false);
                status.setText(result);
                busy = false;
                picker.setEnabled(true);
                full.setEnabled(true);
                stop.setVisibility(View.GONE);
            });
        });
    }

    private void updateTotals(Scanner scanner) {
        String summary = scanner.files + " files · " + scanner.members + " archive members\n" +
            scanner.matches + " matches · " + scanner.incomplete + " incomplete\nDefinitions v" + scanner.version;
        runOnUiThread(() -> {
            if (!isDestroyed()) totals.setText(summary);
        });
    }

    private int dp(int size) {
        return Math.round(size * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable background(int color, int radius, int border) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radius));
        if (border != 0) drawable.setStroke(dp(1), border);
        return drawable;
    }

    private LinearLayout panel(LinearLayout target) {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(18), dp(16), dp(18), dp(16));
        panel.setBackground(background(Color.rgb(20, 20, 21), 15, Color.rgb(43, 43, 45)));
        LinearLayout.LayoutParams margin = new LinearLayout.LayoutParams(-1, -2);
        margin.topMargin = dp(13);
        target.addView(panel, margin);
        return panel;
    }

    private TextView label(LinearLayout target, String value, int size, int color, boolean mono) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(size);
        text.setTextColor(color);
        if (mono) text.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        text.setPadding(0, dp(3), 0, dp(5));
        target.addView(text);
        return text;
    }

    private Button button(LinearLayout target, String title, boolean primary, View.OnClickListener click) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(title);
        button.setTextSize(15);
        button.setTextColor(primary ? Color.BLACK : Color.WHITE);
        button.setBackground(background(primary ? RED : Color.rgb(33, 33, 35), 24, 0));
        button.setOnClickListener(click);
        LinearLayout.LayoutParams margin = new LinearLayout.LayoutParams(-1, dp(48));
        margin.topMargin = dp(8);
        target.addView(button, margin);
        return button;
    }

    @Override protected void onDestroy() {
        cancelled.set(true);
        worker.shutdownNow();
        super.onDestroy();
    }
}
