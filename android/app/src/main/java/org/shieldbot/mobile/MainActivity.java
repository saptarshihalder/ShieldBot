package org.shieldbot.mobile;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;


public final class MainActivity extends Activity {
    private static final int PICK = 10;
    private static final int ALL_FILES = 11;
    private static final int LEGACY = 12;
    private static final int RED = Color.rgb(255, 70, 64);
    private static final int MUTED = Color.rgb(168, 165, 165);
    private final android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());
    private boolean resumeRequest;
    private long revision = -1;
    private Button resume;
    private TextView location;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            render();
            handler.postDelayed(this, 650);
        }
    };
    private TextView status;
    private TextView totals;
    private LinearLayout activity;
    private Button picker;
    private Button full;
    private Button stop;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (saved != null) resumeRequest = saved.getBoolean("resume");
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
        label(hero, "DEVICE", 39, Color.WHITE, true);
        label(hero, "PROTECTION.", 39, RED, true);
        label(hero, "Scan shared storage, SD cards and visible installed apps. Android protects private app data.", 16, MUTED, false);
        full = button(hero, "Scan this device", true, view -> device(false));
        resume = button(hero, "Resume scan", false, view -> device(true));
        picker = button(hero, "Choose a file", false, view -> chooseFile());
        stop = button(hero, "Cancel scan", false, view ->
            startService(new Intent(this, ScanService.class).setAction("cancel")));

        LinearLayout results = panel(body);
        label(results, "SCAN SUMMARY", 16, Color.WHITE, true);
        status = label(results, "Ready", 16, MUTED, false);
        totals = label(results, "0 files · 0 matches", 18, Color.WHITE, true);
        location = label(results, "", 13, MUTED, false);
        activity = panel(body);
        label(activity, "FINDINGS", 16, Color.WHITE, true);
        label(activity, "Matches and files that could not be fully inspected appear here.", 15, MUTED, false);
        stop.setVisibility(View.GONE);
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putBoolean("resume", resumeRequest);
    }

    private void chooseFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(intent, PICK);
    }

    private void device(boolean resume) {
        resumeRequest = resume;
        requestAccess();
    }

    private void launch(Uri file) {
        Intent intent = new Intent(this, ScanService.class).setAction(file == null && resumeRequest ? "resume" : "scan");
        if (file != null) intent.setData(file).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startForegroundService(intent);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED && !getSharedPreferences("scan", MODE_PRIVATE).getBoolean("askedNotify", false)) {
            getSharedPreferences("scan", MODE_PRIVATE).edit().putBoolean("askedNotify", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 13);
        }
    }

    private void requestAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            if (Environment.isExternalStorageManager()) {
                launch(null);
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
            launch(null);
        } else {
            requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, LEGACY);
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code == ALL_FILES && Build.VERSION.SDK_INT >= 30) {
            if (Environment.isExternalStorageManager()) launch(null);
            else permissionDenied("All-files access is required for a full scan.");
        }
        if (code == PICK && result == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            launch(uri);
        }
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code == LEGACY && results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            launch(null);
        } else if (code == LEGACY) {
            permissionDenied("Storage access is required for a full scan.");
        }
    }

    private void permissionDenied(String reason) {
        getSharedPreferences("scan", MODE_PRIVATE).edit().putString("status", reason).apply();
        render();
    }

    private void render() {
        android.content.SharedPreferences prefs = getSharedPreferences("scan", MODE_PRIVATE);
        boolean active = ScanService.running;
        String message = prefs.getString("status", "Ready");
        if (!active && message.equals("Scanning…")) message = "Scan interrupted";
        status.setText(message);
        totals.setText(prefs.getString("summary", "0 files · 0 matches"));
        location.setText(active ? prefs.getString("path", "") : "");
        full.setEnabled(!active);
        picker.setEnabled(!active);
        resume.setVisibility(!active && prefs.getBoolean("resume", false) ? View.VISIBLE : View.GONE);
        stop.setVisibility(active ? View.VISIBLE : View.GONE);
        long latest = prefs.getLong("revision", 0);
        if (latest != revision) {
            revision = latest;
            while (activity.getChildCount() > 2) activity.removeViewAt(2);
            String previous = "";
            for (String[] row : DeviceJob.report(this, prefs.getString("database", "device.sqlite"))) {
                String group = row[0].equals("Signature match") ? "Detections" : "Coverage details";
                if (!previous.equals(group)) label(activity, group, 16, Color.WHITE, true);
                label(activity, row[0], 15, group.equals("Detections") ? RED : MUTED, true);
                label(activity, row[1], 13, MUTED, false);
                previous = group;
            }
        }
    }

    @Override protected void onStart() {
        super.onStart();
        handler.post(refresh);
    }

    @Override protected void onStop() {
        handler.removeCallbacks(refresh);
        super.onStop();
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

}
