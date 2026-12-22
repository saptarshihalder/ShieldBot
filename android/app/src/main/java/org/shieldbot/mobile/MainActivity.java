package org.shieldbot.mobile;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.provider.Settings;
import android.text.InputType;
import android.text.format.DateUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
    private static final int NOTIFY = 13;
    private static final int MODEL = 14;
    private static final int RED = 0xFFFF2D2D;
    private static final int WHITE = 0xFFFFFFFF;
    private static final int MUTED = 0xFF9A9A9A;
    private static final int AMBER = 0xFFFFB020;
    private static final int LINE = 0xFF222222;
    private static final int PANEL = 0xFF0B0B0B;
    private static final String[] TABS = {"shield", "scan", "apps", "vault", "links"};
    private static final String[] TAB_LABELS = {"SHIELD", "SCAN", "APPS", "VAULT", "ASK"};
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final List<Finding> findings = new ArrayList<>();
    private final Runnable ticker = new Runnable() {
        @Override public void run() {
            if (tab.equals("shield")) refreshShield();
            if (tab.equals("scan") && busy) refreshScanTotals();
            ui.postDelayed(this, 1000);
        }
    };
    private String tab = "shield";
    private String subject;
    private String pendingLink;
    private TextView modelStatus;
    private String modelProgress;
    private boolean busy;
    private boolean showGaps;
    private Scanner active;
    private String scanState = "READY";
    private FrameLayout root;
    private ScrollView scroll;
    private LinearLayout body;
    private LinearLayout nav;
    private TextView liveText;
    private View liveLed;
    private DotText hero;
    private TextView heroLead;
    private TextView eyebrow;
    private TextView uptime;
    private DotText[] tiles;
    private TextView[] tileSubs;
    private DotBar layers;
    private TextView layerLegend;
    private DotScope scope;
    private TextView scopeState;
    private LinearLayout feed;
    private LinearLayout setup;
    private TextView primary;
    private DotText scanFiles;
    private TextView scanTotals;
    private TextView scanStatus;
    private LinearLayout scanResults;
    private String lastFeed = "";

    private static final class Finding {
        final Scanner.Verdict verdict;
        final String path;

        Finding(Scanner.Verdict verdict, String path) {
            this.verdict = verdict;
            this.path = path;
        }
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(Color.BLACK);
        getWindow().setNavigationBarColor(Color.BLACK);
        root = new FrameLayout(this);
        root.setBackground(new DotGrid(getResources().getDisplayMetrics().density));
        scroll = new ScrollView(this);
        scroll.setClipToPadding(false);
        scroll.setFillViewport(true);
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(body, new ViewGroup.LayoutParams(-1, -2));
        root.addView(scroll, new FrameLayout.LayoutParams(-1, -1));
        nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setPadding(dp(5), dp(5), dp(5), dp(5));
        nav.setBackground(shape(0xF0050505, 999, 0xFF2A2A2A));
        FrameLayout.LayoutParams navParams = new FrameLayout.LayoutParams(-1, dp(56), Gravity.BOTTOM);
        root.addView(nav, navParams);
        applyInsets(0, 0, 0, 0);
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
                applyInsets(bars.left, bars.top, bars.right, bars.bottom);
            } else {
                applyInsets(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(), insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            }
            return insets;
        });
        setContentView(root);
        for (int i = 0; i < TABS.length; i++) {
            String name = TABS[i];
            TextView item = mono(TAB_LABELS[i], 11, WHITE, true);
            item.setGravity(Gravity.CENTER);
            item.setOnClickListener(view -> show(name));
            nav.addView(item, new LinearLayout.LayoutParams(0, -1, 1));
        }
        if (getSharedPreferences(GuardService.PREFS, MODE_PRIVATE).getBoolean("enabled", true)) {
            try {
                GuardService.start(this);
            } catch (RuntimeException ignored) {
            }
        }
        handle(getIntent());
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && !getSharedPreferences(GuardService.PREFS, MODE_PRIVATE).getBoolean("asked_notify", false)) {
            getSharedPreferences(GuardService.PREFS, MODE_PRIVATE).edit().putBoolean("asked_notify", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFY);
        }
    }

    private void applyInsets(int left, int top, int right, int bottom) {
        scroll.setPadding(dp(16) + left, dp(12) + top, dp(16) + right, dp(84) + bottom);
        FrameLayout.LayoutParams params = (FrameLayout.LayoutParams) nav.getLayoutParams();
        params.setMargins(dp(14) + left, 0, dp(14) + right, dp(12) + bottom);
        nav.setLayoutParams(params);
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handle(intent);
    }

    private void handle(Intent intent) {
        String target = intent.getStringExtra("tab");
        subject = intent.getStringExtra("subject");
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
            String text = intent.getStringExtra(Intent.EXTRA_TEXT);
            if (text != null) {
                pendingLink = text.trim();
                target = "links";
            }
        }
        show(target == null ? tab : target);
    }

    @Override protected void onResume() {
        super.onResume();
        ui.post(ticker);
        if (tab.equals("shield")) show("shield");
    }

    @Override protected void onPause() {
        ui.removeCallbacks(ticker);
        super.onPause();
    }

    private void show(String name) {
        tab = name;
        body.removeAllViews();
        header();
        for (int i = 0; i < nav.getChildCount(); i++) {
            TextView item = (TextView) nav.getChildAt(i);
            boolean on = TABS[i].equals(name);
            item.setTextColor(on ? Color.BLACK : WHITE);
            item.setBackground(on ? shape(WHITE, 999, 0) : null);
        }
        switch (name) {
            case "scan": buildScan(); break;
            case "apps": buildApps(); break;
            case "vault": buildVault(); break;
            case "links": buildLinks(); break;
            default: buildShield(); break;
        }
        scroll.scrollTo(0, 0);
    }

    private void header() {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(4), 0, dp(4), dp(10));
        ImageView icon = new ImageView(this);
        icon.setImageResource(R.drawable.ic_shield);
        icon.setPadding(dp(8), dp(8), dp(8), dp(8));
        icon.setBackground(shape(0xFF0D0D0D, 12, 0xFF2A2A2A));
        row.addView(icon, new LinearLayout.LayoutParams(dp(40), dp(40)));
        DotText brand = new DotText(this, 2.6f);
        brand.set(new String[]{"SHIELDBOT."}, new int[]{WHITE});
        LinearLayout.LayoutParams brandParams = new LinearLayout.LayoutParams(0, -2, 1);
        brandParams.leftMargin = dp(12);
        brandParams.rightMargin = dp(12);
        row.addView(brand, brandParams);
        LinearLayout live = new LinearLayout(this);
        live.setGravity(Gravity.CENTER_VERTICAL);
        live.setPadding(dp(12), dp(7), dp(14), dp(7));
        live.setBackground(shape(0xFF0D0D0D, 999, 0xFF2A2A2A));
        liveLed = led(MUTED);
        live.addView(liveLed);
        liveText = mono("—", 10, WHITE, true);
        liveText.setPadding(dp(8), 0, 0, 0);
        live.addView(liveText);
        row.addView(live);
        body.addView(row);
        updateLive();
    }

    private void updateLive() {
        boolean on = GuardService.isRunning();
        boolean threat = recentThreat() != null;
        int color = threat ? RED : on && GuardService.hasFileAccess() ? WHITE : AMBER;
        ((GradientDrawable) liveLed.getBackground()).setColor(color);
        liveText.setText(threat ? "THREAT" : on ? (GuardService.hasFileAccess() ? "PROTECTED" : "PARTIAL") : "OFF");
    }

    private JSONObject recentThreat() {
        for (JSONObject entry : Journal.get(this).entries(20)) {
            String action = entry.optString("action");
            if ((action.equals("quarantine") || action.equals("app_flagged")) && System.currentTimeMillis() - entry.optLong("time") < 5 * 60 * 1000) {
                return entry;
            }
        }
        return null;
    }

    private void buildShield() {
        LinearLayout heroPanel = panel(true);
        LinearLayout top = new LinearLayout(this);
        top.setGravity(Gravity.CENTER_VERTICAL);
        eyebrow = mono("", 10, 0xFFCFCFCF, false);
        top.addView(led(RED));
        LinearLayout.LayoutParams eyebrowParams = new LinearLayout.LayoutParams(0, -2, 1);
        eyebrowParams.leftMargin = dp(10);
        top.addView(eyebrow, eyebrowParams);
        uptime = pill("UPTIME —", false);
        top.addView(uptime);
        heroPanel.addView(top);
        heroPanel.addView(divider());
        hero = new DotText(this, 7.5f);
        LinearLayout.LayoutParams heroParams = new LinearLayout.LayoutParams(-1, -2);
        heroParams.topMargin = dp(18);
        heroPanel.addView(hero, heroParams);
        heroLead = sans("", 15, 0xFFDADADA);
        heroLead.setPadding(0, dp(16), 0, dp(6));
        heroPanel.addView(heroLead);
        primary = button("", "red", view -> primaryAction());
        heroPanel.addView(primary, buttonParams());
        LinearLayout pair = new LinearLayout(this);
        pair.addView(button("FULL SCAN", "white", view -> {
            show("scan");
            confirmFullScan();
        }), new LinearLayout.LayoutParams(0, dp(50), 1));
        View spacer = new View(this);
        pair.addView(spacer, new LinearLayout.LayoutParams(dp(10), 1));
        pair.addView(button("CHECK APPS", "ghost", view -> show("apps")), new LinearLayout.LayoutParams(0, dp(50), 1));
        LinearLayout.LayoutParams pairParams = new LinearLayout.LayoutParams(-1, dp(50));
        pairParams.topMargin = dp(10);
        heroPanel.addView(pair, pairParams);

        setup = panel(false);
        setup.setVisibility(View.GONE);

        LinearLayout telemetry = panel(false);
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(mono("TELEMETRY // PROTECTION MATRIX", 11, WHITE, true), new LinearLayout.LayoutParams(0, -2, 1));
        telemetry.addView(head);
        String[] labels = {"FILES CHECKED", "THREATS STOPPED", "APPS CHECKED", "DEFINITIONS"};
        tiles = new DotText[4];
        tileSubs = new TextView[4];
        for (int row = 0; row < 2; row++) {
            LinearLayout line = new LinearLayout(this);
            for (int col = 0; col < 2; col++) {
                int index = row * 2 + col;
                LinearLayout tile = new LinearLayout(this);
                tile.setOrientation(LinearLayout.VERTICAL);
                tile.setPadding(dp(14), dp(12), dp(14), dp(12));
                tile.setBackground(shape(0xFF080808, 16, LINE));
                tile.addView(mono(labels[index], 9, MUTED, false));
                tiles[index] = new DotText(this, 4f);
                LinearLayout.LayoutParams numberParams = new LinearLayout.LayoutParams(-1, -2);
                numberParams.topMargin = dp(10);
                numberParams.bottomMargin = dp(10);
                tile.addView(tiles[index], numberParams);
                tileSubs[index] = mono("", 9, MUTED, false);
                tile.addView(tileSubs[index]);
                LinearLayout.LayoutParams tileParams = new LinearLayout.LayoutParams(0, -2, 1);
                if (col == 0) tileParams.rightMargin = dp(5);
                else tileParams.leftMargin = dp(5);
                line.addView(tile, tileParams);
            }
            LinearLayout.LayoutParams lineParams = new LinearLayout.LayoutParams(-1, -2);
            lineParams.topMargin = dp(10);
            telemetry.addView(line, lineParams);
        }
        LinearLayout glyph = new LinearLayout(this);
        glyph.setOrientation(LinearLayout.VERTICAL);
        glyph.setPadding(dp(14), dp(12), dp(14), dp(12));
        glyph.setBackground(shape(0xFF080808, 16, LINE));
        glyph.addView(mono("GLYPH // PROTECTION LAYERS", 9, MUTED, false));
        layers = new DotBar(this);
        LinearLayout.LayoutParams barParams = new LinearLayout.LayoutParams(-1, -2);
        barParams.topMargin = dp(12);
        barParams.bottomMargin = dp(10);
        glyph.addView(layers, barParams);
        layerLegend = mono("", 9, MUTED, false);
        glyph.addView(layerLegend);
        LinearLayout.LayoutParams glyphParams = new LinearLayout.LayoutParams(-1, -2);
        glyphParams.topMargin = dp(10);
        telemetry.addView(glyph, glyphParams);

        LinearLayout scopePanel = panel(false);
        LinearLayout scopeHead = sectionHead(scopePanel, "SCOPE");
        scopeState = pill("IDLE", false);
        scopeHead.addView(scopeState);
        scope = new DotScope(this);
        scopePanel.addView(scope, new LinearLayout.LayoutParams(-1, -2));

        LinearLayout feedPanel = panel(false);
        LinearLayout feedHead = sectionHead(feedPanel, "LIVE FEED");
        TextView all = pill("ALL ACTIVITY ↗", false);
        all.setOnClickListener(view -> show("vault"));
        feedHead.addView(all);
        feed = new LinearLayout(this);
        feed.setOrientation(LinearLayout.VERTICAL);
        feedPanel.addView(feed);
        if (GuardService.isRunning()) {
            TextView off = button("TURN OFF PROTECTION", "ghost", view -> new AlertDialog.Builder(this)
                .setTitle("Turn off real-time protection?")
                .setMessage("New files and apps will not be checked until you turn it back on, and it will not start after a restart.")
                .setNegativeButton("Keep on", null)
                .setPositiveButton("Turn off", (dialog, which) -> {
                    GuardService.stop(this);
                    ui.postDelayed(() -> show("shield"), 400);
                }).show());
            off.setTextColor(0xFFFF8A8A);
            LinearLayout.LayoutParams offParams = buttonParams();
            offParams.topMargin = dp(14);
            body.addView(off, offParams);
        }
        lastFeed = "";
        refreshShield();
    }

    private void primaryAction() {
        if (!GuardService.isRunning()) {
            GuardService.start(this);
            ui.postDelayed(this::refreshShield, 600);
        } else if (!GuardService.hasFileAccess()) {
            requestAllFiles();
        } else {
            show("scan");
            confirmFullScan();
        }
    }

    private void refreshShield() {
        if (hero == null || !tab.equals("shield")) return;
        updateLive();
        SharedPreferences prefs = getSharedPreferences(GuardService.PREFS, MODE_PRIVATE);
        boolean on = GuardService.isRunning();
        boolean files = GuardService.hasFileAccess();
        boolean notify = Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        boolean battery = getSystemService(PowerManager.class).isIgnoringBatteryOptimizations(getPackageName());
        JSONObject threat = recentThreat();
        if (threat != null) {
            hero.set(new String[]{"THREAT", "STOPPED."}, new int[]{WHITE, RED});
            String what = threat.optString("action").equals("app_flagged") ? threat.optString("label") : new File(threat.optString("path")).getName();
            heroLead.setText((threat.optString("action").equals("app_flagged") ? "Risky app flagged: " : "Quarantined: ") + what + " · " + threat.optString("reason"));
        } else if (on && files) {
            hero.set(new String[]{"PROTECTED", "IN REAL TIME."}, new int[]{WHITE, RED});
            heroLead.setText("Watching supported downloads, chat media and new apps on this device.");
        } else if (on) {
            hero.set(new String[]{"PARTLY", "PROTECTED."}, new int[]{WHITE, AMBER});
            heroLead.setText("New and updated apps are being checked. Allow all-files access so ShieldBot can also catch dangerous downloads and chat attachments.");
        } else {
            hero.set(new String[]{"PROTECTION", "OFF."}, new int[]{WHITE, RED});
            heroLead.setText("Real-time protection is switched off. Turn it on to check new files and apps as they arrive.");
        }
        primary.setText(!on ? "TURN ON PROTECTION" : !files ? "ALLOW FILE PROTECTION ↗" : "QUICK FULL SCAN ↗");
        int active = 0;
        boolean[] states = {on && files, on, true, MessageGuard.enabled(this), prefs.getBoolean("enabled", false), notify};
        String[] names = {"FILES", "APP WATCH", "VAULT", "MESSAGES", "BOOT", "ALERTS"};
        StringBuilder legend = new StringBuilder();
        for (int i = 0; i < states.length; i++) {
            if (states[i]) active++;
            legend.append(states[i] ? "■ " : "□ ").append(names[i]).append("   ");
        }
        layers.set(states);
        layerLegend.setText(legend.toString().trim());
        eyebrow.setText("UNIT // SB-AND / STREAM // " + (on ? "LIVE" : "IDLE") + " / " + active + "-LAYER ENGINE");
        long started = prefs.getLong("started", 0);
        uptime.setText(on && started > 0 ? "UP " + compact((System.currentTimeMillis() - started) / 1000) : "OFF");
        long threats = prefs.getLong("threats", 0);
        int vault = 0;
        try {
            vault = Vault.get(this).count();
        } catch (Exception ignored) {
        }
        tiles[0].set(new String[]{String.valueOf(prefs.getLong("files", 0))}, new int[]{WHITE});
        tileSubs[0].setText(on ? "SINCE INSTALL" : "PROTECTION OFF");
        tiles[1].set(new String[]{String.valueOf(threats)}, new int[]{threats > 0 ? RED : WHITE});
        tileSubs[1].setText(vault + " IN VAULT");
        tiles[2].set(new String[]{String.valueOf(prefs.getInt("apps_total", 0) + prefs.getLong("apps", 0))}, new int[]{WHITE});
        tileSubs[2].setText(GuardService.flaggedApps(this).size() + " FLAGGED");
        try {
            Definitions definitions = Definitions.get(this);
            tiles[3].set(new String[]{"V" + definitions.version}, new int[]{WHITE});
            tileSubs[3].setText(definitions.rules + " INDICATORS");
        } catch (Exception error) {
            tiles[3].set(new String[]{"--"}, new int[]{RED});
        }
        scope.set(on, threat != null);
        scopeState.setText(on ? (files ? "WATCHING" : "APPS ONLY") : "IDLE");
        setup.removeAllViews();
        boolean missing = !files || !notify || !battery;
        setup.setVisibility(missing ? View.VISIBLE : View.GONE);
        if (missing) {
            sectionHead(setup, "SETUP");
            if (!files) setupRow("ALL-FILES ACCESS", "Needed to check downloads, WhatsApp and Telegram files as they arrive.", this::requestAllFiles);
            if (!notify) setupRow("NOTIFICATIONS", "So ShieldBot can warn you the moment it finds something.", () -> {
                if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFY);
            });
            if (!battery) setupRow("RUN UNRESTRICTED", "Reduces background restrictions on protection. Battery use varies.", () -> {
                try {
                    startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName())));
                } catch (Exception error) {
                    startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                }
            });
        }
        List<JSONObject> entries = Journal.get(this).entries(8);
        String key = entries.isEmpty() ? "" : entries.get(0).optString("hash");
        if (!key.equals(lastFeed)) {
            lastFeed = key;
            feed.removeAllViews();
            if (entries.isEmpty()) feed.addView(empty("ALL QUIET", "Detections, blocks and app checks appear here as they happen."));
            for (JSONObject entry : entries) feed.addView(journalRow(entry));
        }
    }

    private void setupRow(String title, String text, Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(12), dp(10), dp(12));
        row.setBackground(shape(0xFF080808, 16, LINE));
        LinearLayout words = new LinearLayout(this);
        words.setOrientation(LinearLayout.VERTICAL);
        words.addView(mono(title, 11, WHITE, true));
        TextView detail = sans(text, 13, MUTED);
        detail.setPadding(0, dp(4), dp(8), 0);
        words.addView(detail);
        row.addView(words, new LinearLayout.LayoutParams(0, -2, 1));
        TextView allow = button("ALLOW", "white", view -> action.run());
        allow.setTextSize(11);
        row.addView(allow, new LinearLayout.LayoutParams(dp(92), dp(40)));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(10);
        setup.addView(row, params);
    }

    private View journalRow(JSONObject entry) {
        String action = entry.optString("action");
        String title;
        int color = MUTED;
        String detail = entry.optString("path", "");
        switch (action) {
            case "quarantine": title = "THREAT QUARANTINED"; color = RED; detail = shortPath(detail) + " · " + entry.optString("reason"); break;
            case "quarantine_failed": title = "COULD NOT ISOLATE"; color = RED; break;
            case "suspicious": title = "SUSPICIOUS FILE"; color = AMBER; detail = shortPath(detail) + " · " + entry.optString("reason"); break;
            case "app_flagged": title = "APP FLAGGED"; color = RED; detail = entry.optString("label") + " · " + entry.optString("reason"); break;
            case "app_installed": title = "APP INSTALLED · CHECKED"; color = WHITE; detail = entry.optString("label"); break;
            case "app_updated": title = "APP UPDATED · CHECKED"; color = WHITE; detail = entry.optString("label"); break;
            case "apps_audited": title = "ALL APPS CHECKED"; color = WHITE; detail = entry.optInt("apps") + " apps · " + entry.optInt("flagged") + " flagged"; break;
            case "restore": title = "RESTORED FROM VAULT"; detail = shortPath(detail); break;
            case "delete": title = "DELETED FROM VAULT"; detail = shortPath(detail); break;
            case "link_flagged": title = "LINK FLAGGED"; color = AMBER; detail = entry.optString("host"); break;
            case "message_flagged": title = "SCAM MESSAGE"; color = "dangerous".equals(entry.optString("verdict")) ? RED : AMBER;
                detail = entry.optString("app") + (entry.optBoolean("ai") ? " · AI CHECKED" : ""); break;
            case "scan_complete": title = "SCAN COMPLETE"; color = WHITE; detail = entry.optLong("files") + " files · " + entry.optLong("threats") + " threats"; break;
            case "protection_started": title = "PROTECTION STARTED"; color = WHITE; detail = entry.optBoolean("file_access") ? "Files and apps" : "Apps only"; break;
            case "protection_stopped": title = "PROTECTION STOPPED"; color = AMBER; detail = ""; break;
            case "protection_interrupted": title = "PROTECTION INTERRUPTED"; color = AMBER; detail = "Android stopped the service; it restarts automatically"; break;
            default: title = action.replace('_', ' ').toUpperCase(Locale.ROOT); break;
        }
        return row(color, title, detail, DateUtils.getRelativeTimeSpanString(entry.optLong("time"), System.currentTimeMillis(),
            DateUtils.MINUTE_IN_MILLIS, DateUtils.FORMAT_ABBREV_RELATIVE).toString().toUpperCase(Locale.ROOT));
    }

    private void buildScan() {
        LinearLayout panel = panel(true);
        LinearLayout head = sectionHead(panel, "SCAN");
        head.addView(pill(scanState, false));
        TextView lead = sans("ShieldBot hashes readable files and checks supported archives and app packages within scan limits.", 14, MUTED);
        lead.setPadding(0, 0, 0, dp(8));
        panel.addView(lead);
        panel.addView(button(busy ? "SCANNING…" : "CHOOSE A FILE ↗", "red", view -> {
            if (!busy) chooseFile();
        }), buttonParams());
        panel.addView(button("FULL SCAN · ALL STORAGE", "white", view -> {
            if (!busy) confirmFullScan();
        }), buttonParams());
        if (busy) panel.addView(button("CANCEL SCAN", "ghost", view -> {
            cancelled.set(true);
            scanStatus.setText("Cancelling…");
        }), buttonParams());
        LinearLayout stats = panel(false);
        sectionHead(stats, "TOTALS");
        scanFiles = new DotText(this, 5f);
        stats.addView(scanFiles, new LinearLayout.LayoutParams(-1, -2));
        scanTotals = mono("", 11, MUTED, false);
        scanTotals.setPadding(0, dp(12), 0, dp(4));
        stats.addView(scanTotals);
        scanStatus = sans("", 14, WHITE);
        stats.addView(scanStatus);
        refreshScanTotals();
        LinearLayout results = panel(false);
        sectionHead(results, "FINDINGS");
        scanResults = new LinearLayout(this);
        scanResults.setOrientation(LinearLayout.VERTICAL);
        results.addView(scanResults);
        if (subject != null && new File(subject).isFile()) {
            Finding pinned = null;
            for (Finding finding : findings) if (finding.path.equals(subject)) pinned = finding;
            if (pinned == null) {
                String path = subject;
                worker.submit(() -> {
                    try {
                        Scanner scanner = new Scanner(Definitions.get(this), () -> false, (v, p) -> { });
                        Scanner.Verdict verdict = scanner.file(new File(path));
                        runOnUiThread(() -> {
                            findings.add(0, new Finding(verdict, path));
                            if (tab.equals("scan")) renderFindings();
                        });
                    } catch (Exception ignored) {
                    }
                });
            }
        }
        renderFindings();
    }

    private void refreshScanTotals() {
        if (scanFiles == null || !tab.equals("scan")) return;
        Scanner scanner = active;
        long files = scanner == null ? 0 : scanner.files;
        scanFiles.set(new String[]{files + " FILES"}, new int[]{WHITE});
        if (scanner != null) {
            scanTotals.setText(scanner.members + " ARCHIVE MEMBERS · " + human(scanner.bytes) + " READ\n" + scanner.matches + " THREATS · "
                + scanner.suspicious + " SUSPICIOUS · " + scanner.incomplete + " INCOMPLETE · DEFINITIONS V" + scanner.version());
        } else {
            scanTotals.setText("NO SCAN YET");
        }
        if (!busy && scanStatus.getText().length() == 0) scanStatus.setText("Ready");
    }

    private void renderFindings() {
        if (scanResults == null) return;
        scanResults.removeAllViews();
        if (findings.isEmpty()) {
            scanResults.addView(empty(busy ? "SCANNING" : "NOTHING FOUND", "Threats and suspicious files appear here."));
            return;
        }
        List<Finding> gaps = new ArrayList<>();
        int shown = 0;
        for (Finding finding : findings) {
            if ("incomplete".equals(finding.verdict.kind)) {
                gaps.add(finding);
                continue;
            }
            if (shown++ >= 150) continue;
            scanResults.addView(findingCard(finding));
        }
        if (shown == 0) scanResults.addView(empty(busy ? "NO THREATS YET" : "NO THREATS", "Nothing dangerous or suspicious was found."));
        if (!gaps.isEmpty()) scanResults.addView(gapCard(gaps));
    }

    private View findingCard(Finding finding) {
        Scanner.Verdict verdict = finding.verdict;
        boolean threat = verdict.level() == 2;
        LinearLayout card = card(threat);
        card.addView(mono(threat ? "THREAT" : "SUSPICIOUS", 11, threat ? RED : AMBER, true));
        card.addView(fileName(finding.path));
        card.addView(folder(finding.path));
        TextView why = sans(verdict.explain(), 13, 0xFFCFCFCF);
        why.setPadding(0, dp(8), 0, 0);
        card.addView(why);
        if (!threat) {
            TextView hint = sans("Suspicious means it does something unusual for its type. Quarantine it unless you know where it came from.", 12, MUTED);
            hint.setPadding(0, dp(4), 0, 0);
            card.addView(hint);
        }
        File file = new File(finding.path);
        if (file.isFile()) {
            LinearLayout actions = new LinearLayout(this);
            actions.setPadding(0, dp(12), 0, 0);
            actions.addView(small("QUARANTINE", "red", view -> worker.submit(() -> {
                try {
                    Vault.get(this).isolate(file, verdict);
                    toast("Moved to the vault.");
                    runOnUiThread(() -> {
                        findings.remove(finding);
                        renderFindings();
                    });
                } catch (Exception error) {
                    toast(error.getMessage());
                }
            })));
            actions.addView(small("ALLOW", "ghost", view -> {
                try {
                    Definitions.get(this).allow(verdict.sha256, "Allowed " + file.getName());
                    Journal.get(this).record("allowed", "path", finding.path, "sha256", verdict.sha256);
                    findings.remove(finding);
                    renderFindings();
                } catch (Exception error) {
                    toast(error.getMessage());
                }
            }));
            card.addView(actions);
        }
        return card;
    }

    private View gapCard(List<Finding> gaps) {
        LinearLayout card = card(false);
        card.addView(mono("PARTLY CHECKED · " + gaps.size() + (gaps.size() == 1 ? " FILE" : " FILES"), 11, WHITE, true));
        TextView explain = sans("These checks were incomplete. For example, ShieldBot may not be able to inspect encrypted or very large archives. Treat these files as unverified.", 13, MUTED);
        explain.setPadding(0, dp(6), 0, 0);
        card.addView(explain);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setVisibility(showGaps ? View.VISIBLE : View.GONE);
        int count = 0;
        for (Finding gap : gaps) {
            if (count++ >= 100) break;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(0, dp(12), 0, 0);
            row.addView(fileName(gap.path));
            row.addView(folder(gap.path));
            TextView reason = sans(String.join(" · ", gap.verdict.reasons), 12, MUTED);
            reason.setPadding(0, dp(2), 0, 0);
            row.addView(reason);
            list.addView(row);
        }
        TextView toggle = small(showGaps ? "HIDE" : "SHOW FILES", "ghost", null);
        toggle.setOnClickListener(view -> {
            showGaps = !showGaps;
            list.setVisibility(showGaps ? View.VISIBLE : View.GONE);
            toggle.setText(showGaps ? "HIDE" : "SHOW FILES");
        });
        LinearLayout actions = new LinearLayout(this);
        actions.setPadding(0, dp(12), 0, 0);
        actions.addView(toggle);
        card.addView(actions);
        card.addView(list);
        return card;
    }

    private TextView fileName(String path) {
        String name = path.contains(" › ") ? path.substring(path.lastIndexOf('/', path.indexOf(" › ")) + 1) : new File(path).getName();
        TextView text = sans(name, 15, WHITE);
        text.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        text.setPadding(0, dp(6), 0, dp(2));
        return text;
    }

    private TextView folder(String path) {
        String base = path.contains(" › ") ? path.substring(0, path.indexOf(" › ")) : path;
        File parent = new File(base).getParentFile();
        String where = parent == null ? base : parent.getPath();
        String storage = Environment.getExternalStorageDirectory().getPath();
        if (where.startsWith(storage)) where = "Phone" + where.substring(storage.length());
        TextView text = mono(where, 10, MUTED, false);
        text.setLetterSpacing(0.04f);
        text.setSingleLine(true);
        text.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        return text;
    }

    private void buildApps() {
        LinearLayout panel = panel(true);
        sectionHead(panel, "APPS");
        TextView lead = sans("With protection on, ShieldBot checks visible app installs and updates against known threats and looks for risky permission combinations.", 14, MUTED);
        lead.setPadding(0, 0, 0, dp(8));
        panel.addView(lead);
        SharedPreferences prefs = getSharedPreferences(GuardService.PREFS, MODE_PRIVATE);
        long audited = prefs.getLong("full_audit", 0);
        TextView facts = mono(prefs.getInt("apps_total", 0) + " APPS · LAST FULL CHECK " + (audited == 0 ? "NEVER" :
            DateUtils.getRelativeTimeSpanString(audited).toString().toUpperCase(Locale.ROOT)), 10, MUTED, false);
        panel.addView(facts);
        if (prefs.contains("apps_deep")) panel.addView(sans("Apps checked with Qwen on the last audit: "
            + prefs.getInt("apps_deep", 0), 14, MUTED));
        TextView check = button("CHECK ALL APPS NOW", "red", null);
        check.setOnClickListener(view -> {
            check.setText("CHECKING…");
            worker.submit(() -> {
                try {
                    AppRisk risk = new AppRisk(this, Definitions.get(this));
                    List<String> names = risk.userPackages();
                    int flagged = 0;
                    int deep = 0;
                    for (String name : names) {
                        try {
                            AppRisk.Report report = risk.audit(name);
                            GuardService.store(this, report);
                            if (report.level() > 0) flagged++;
                            if (report.usedQwen) deep++;
                        } catch (PackageManager.NameNotFoundException ignored) {
                        }
                    }
                    prefs.edit().putLong("full_audit", System.currentTimeMillis()).putInt("apps_total", names.size()).putInt("apps_risky", flagged).putInt("apps_deep", deep).apply();
                    Journal.get(this).record("apps_audited", "apps", names.size(), "flagged", flagged);
                } catch (Exception error) {
                    toast(error.getMessage());
                }
                runOnUiThread(() -> {
                    if (tab.equals("apps")) show("apps");
                });
            });
        });
        panel.addView(check, buttonParams());
        LinearLayout list = panel(false);
        sectionHead(list, "NEEDS REVIEW");
        List<JSONObject> apps = GuardService.flaggedApps(this);
        if (apps.isEmpty()) list.addView(empty("ALL CLEAR", "No installed app holds a risky combination of access."));
        for (JSONObject app : apps) {
            String name = app.optString("package");
            boolean dangerous = app.optInt("level") == 2;
            LinearLayout card = card(dangerous);
            if (name.equals(subject)) card.setBackground(shape(0xFF1A0707, 18, RED));
            card.addView(mono(dangerous ? "DANGEROUS · " + app.optInt("score") : "REVIEW · " + app.optInt("score"), 11, dangerous ? RED : AMBER, true));
            DotText label = new DotText(this, 2.4f);
            label.set(new String[]{ascii(app.optString("label"))}, new int[]{WHITE});
            LinearLayout.LayoutParams labelParams = new LinearLayout.LayoutParams(-1, -2);
            labelParams.topMargin = dp(8);
            labelParams.bottomMargin = dp(6);
            card.addView(label, labelParams);
            card.addView(mono(name, 10, MUTED, false));
            JSONArray reasons = app.optJSONArray("reasons");
            String signature = app.optString("signature", "");
            StringBuilder text = new StringBuilder();
            if (!signature.isEmpty() && !signature.equals("null")) text.append("Matches ").append(signature).append(" in ShieldBot's definitions\n");
            for (int i = 0; reasons != null && i < reasons.length(); i++) text.append("• ").append(reasons.optString(i)).append('\n');
            TextView why = sans(text.toString().trim(), 13, 0xFFCFCFCF);
            why.setPadding(0, dp(8), 0, 0);
            card.addView(why);
            LinearLayout actions = new LinearLayout(this);
            actions.setPadding(0, dp(12), 0, 0);
            actions.addView(small("UNINSTALL", "red", view -> startActivity(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + name)))));
            actions.addView(small("APP INFO", "ghost", view -> startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + name)))));
            String sha = app.optString("sha256", "");
            if (!sha.isEmpty() && !sha.equals("null")) actions.addView(small("TRUST", "ghost", view -> {
                try {
                    Definitions.get(this).allow(sha, "Trusted app " + name);
                    getSharedPreferences("apps", MODE_PRIVATE).edit().remove(name).apply();
                    Journal.get(this).record("app_trusted", "package", name);
                    show("apps");
                } catch (Exception error) {
                    toast(error.getMessage());
                }
            }));
            card.addView(actions);
            list.addView(card);
        }
    }

    private void buildVault() {
        LinearLayout panel = panel(true);
        LinearLayout head = sectionHead(panel, "VAULT");
        List<JSONObject> items = new ArrayList<>();
        try {
            items = Vault.get(this).list(false);
        } catch (Exception ignored) {
        }
        head.addView(pill(items.size() + (items.size() == 1 ? " ITEM" : " ITEMS"), false));
        TextView lead = sans("Quarantined files are encrypted with a key kept in this phone's secure hardware and cannot be opened or run. Restoring a file you trust also allows it in future scans.", 14, MUTED);
        lead.setPadding(0, 0, 0, dp(6));
        panel.addView(lead);
        if (items.isEmpty()) panel.addView(empty("VAULT EMPTY", "Nothing has been quarantined."));
        for (JSONObject item : items) {
            String id = item.optString("id");
            String name = new File(item.optString("path")).getName();
            LinearLayout card = card(true);
            card.addView(mono(item.optString("label", "Threat").toUpperCase(Locale.ROOT) + " · "
                + DateUtils.getRelativeTimeSpanString(item.optLong("time")).toString().toUpperCase(Locale.ROOT), 10, RED, true));
            DotText title = new DotText(this, 2.4f);
            title.set(new String[]{ascii(name)}, new int[]{WHITE});
            LinearLayout.LayoutParams titleParams = new LinearLayout.LayoutParams(-1, -2);
            titleParams.topMargin = dp(8);
            titleParams.bottomMargin = dp(6);
            card.addView(title, titleParams);
            card.addView(folder(item.optString("path")));
            String signature = item.optString("signature", "");
            JSONArray reasons = item.optJSONArray("reasons");
            StringBuilder why = new StringBuilder();
            if (!signature.isEmpty() && !signature.equals("null")) why.append("Matched ").append(signature).append(" in ShieldBot's definitions. ");
            for (int i = 0; reasons != null && i < reasons.length(); i++) why.append(reasons.optString(i)).append(". ");
            TextView explain = sans(why.toString().trim(), 13, 0xFFCFCFCF);
            explain.setPadding(0, dp(8), 0, dp(4));
            card.addView(explain);
            card.addView(mono("SHA-256 " + item.optString("sha256"), 9, MUTED, false));
            LinearLayout actions = new LinearLayout(this);
            actions.setPadding(0, dp(12), 0, 0);
            actions.addView(small("RESTORE", "ghost", view -> new AlertDialog.Builder(this)
                .setTitle("Restore " + name + "?")
                .setMessage("Only restore files you trust. ShieldBot will allow this exact file from now on.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Restore", (dialog, which) -> worker.submit(() -> {
                    try {
                        toast("Restored to " + Vault.get(this).restore(id));
                    } catch (Exception error) {
                        toast(error.getMessage());
                    }
                    runOnUiThread(() -> show("vault"));
                })).show()));
            actions.addView(small("DELETE", "red", view -> new AlertDialog.Builder(this)
                .setTitle("Delete " + name + " for good?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", (dialog, which) -> worker.submit(() -> {
                    try {
                        Vault.get(this).delete(id);
                    } catch (Exception error) {
                        toast(error.getMessage());
                    }
                    runOnUiThread(() -> show("vault"));
                })).show()));
            card.addView(actions);
            panel.addView(card);
        }
        LinearLayout allowedPanel = panel(false);
        sectionHead(allowedPanel, "ALLOWED");
        try {
            Map<String, ?> allowed = Definitions.get(this).allowedFiles();
            if (allowed.isEmpty()) allowedPanel.addView(empty("NONE", "Files and apps you restore or trust are listed here."));
            for (Map.Entry<String, ?> entry : allowed.entrySet()) {
                LinearLayout row = card(false);
                row.addView(mono(String.valueOf(entry.getValue()).toUpperCase(Locale.ROOT), 11, WHITE, true));
                row.addView(mono(entry.getKey(), 9, MUTED, false));
                LinearLayout actions = new LinearLayout(this);
                actions.setPadding(0, dp(10), 0, 0);
                actions.addView(small("REVOKE", "ghost", view -> {
                    try {
                        Definitions.get(this).revoke(entry.getKey());
                        Journal.get(this).record("trust_removed", "sha256", entry.getKey());
                    } catch (Exception ignored) {
                    }
                    show("vault");
                }));
                row.addView(actions);
                allowedPanel.addView(row);
            }
        } catch (Exception ignored) {
        }
        LinearLayout log = panel(false);
        LinearLayout logHead = sectionHead(log, "ACTIVITY");
        long broken = Journal.get(this).verify();
        TextView integrity = pill(broken == 0 ? "CHAIN VERIFIED" : "CHAIN BROKEN AT #" + broken, broken != 0);
        logHead.addView(integrity);
        TextView note = sans("Every detection, restore and app check is written to a signed log on this phone. Changing or removing an entry breaks the chain.", 13, MUTED);
        note.setPadding(0, 0, 0, dp(6));
        log.addView(note);
        List<JSONObject> entries = Journal.get(this).entries(200);
        if (entries.isEmpty()) log.addView(empty("EMPTY", "Nothing has been recorded yet."));
        for (JSONObject entry : entries) log.addView(journalRow(entry));
    }

    private void buildLinks() {
        LinearLayout panel = panel(true);
        LinearLayout head = sectionHead(panel, "ASK SHIELDBOT");
        head.addView(pill(Brain.installed(this) ? "AI · ON DEVICE" : "FAST MODELS", false));
        TextView lead = sans("Paste a link, text message or email — or share it to ShieldBot from any app. Rules, fast models and the on-device AI model judge it together. Nothing leaves this phone.", 14, MUTED);
        lead.setPadding(0, 0, 0, dp(10));
        panel.addView(lead);
        EditText input = new EditText(this);
        input.setHint("https://… or the whole message");
        input.setHintTextColor(0xFF555555);
        input.setTextColor(WHITE);
        input.setTextSize(14);
        input.setMinLines(3);
        input.setMaxLines(8);
        input.setGravity(android.view.Gravity.TOP);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setPadding(dp(18), dp(14), dp(18), dp(14));
        input.setBackground(shape(0xFF050505, 20, 0xFF2A2A2A));
        panel.addView(input, new LinearLayout.LayoutParams(-1, -2));
        LinearLayout result = new LinearLayout(this);
        result.setOrientation(LinearLayout.VERTICAL);
        TextView ask = button("CHECK ↗", "red", null);
        ask.setOnClickListener(view -> judge(result, ask, input.getText().toString()));
        panel.addView(ask, buttonParams());
        LinearLayout.LayoutParams resultParams = new LinearLayout.LayoutParams(-1, -2);
        resultParams.topMargin = dp(12);
        panel.addView(result, resultParams);
        if (pendingLink != null) {
            input.setText(pendingLink);
            pendingLink = null;
            judge(result, ask, input.getText().toString());
        }
        LinearLayout shield = panel(false);
        LinearLayout shieldHead = sectionHead(shield, "SCAM MESSAGE SHIELD");
        boolean listening = MessageGuard.enabled(this);
        shieldHead.addView(pill(listening ? "ON" : "OFF", !listening));
        SharedPreferences counts = getSharedPreferences("messages", MODE_PRIVATE);
        shield.addView(sans(listening
            ? "Incoming SMS, WhatsApp, Telegram, email and other chat notifications are checked on this phone the moment they arrive. "
                + counts.getLong("checked", 0) + " checked · " + counts.getLong("flagged", 0) + " flagged."
            : "Let ShieldBot read message notifications so it can warn you about scam texts, fake delivery fees, KYC and OTP fraud as they arrive. Messages are checked on this phone and never stored or sent anywhere.", 13, MUTED));
        if (!listening) {
            shield.addView(button("TURN ON MESSAGE SHIELD ↗", "white", view ->
                startActivity(new Intent(android.provider.Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))), buttonParams());
        }
        LinearLayout model = panel(false);
        LinearLayout modelHead = sectionHead(model, "AI MODEL");
        boolean ready = Brain.installed(this);
        modelHead.addView(pill(ready ? "QWEN3.5-0.8B" : "NOT INSTALLED", !ready));
        model.addView(sans(ready
            ? "An 873-million-parameter language model runs on this phone with security heads trained on real scam texts, phishing sites and Android malware. It loads only when a message or link needs a closer look, and explains its verdict in plain words."
            : "Add the 873-million-parameter Qwen3.5-0.8B model for deeper checks and plain-language explanations. Download " + ModelStore.FILE + " (574 MB) in your browser and ShieldBot installs it from your Downloads folder. ShieldBot itself never connects to the internet.", 13, MUTED));
        modelStatus = mono(modelProgress == null ? "" : modelProgress, 12, WHITE, true);
        modelStatus.setPadding(0, dp(10), 0, 0);
        modelStatus.setVisibility(modelProgress == null ? View.GONE : View.VISIBLE);
        model.addView(modelStatus);
        if (modelProgress != null) {
            return;
        }
        if (!ready) {
            File found = ModelStore.downloaded();
            if (found != null) {
                model.addView(button("INSTALL FROM DOWNLOADS", "red", view -> installModel(() -> new java.io.FileInputStream(found), found.length(), found)), buttonParams());
            }
            model.addView(button("DOWNLOAD IN BROWSER ↗", found == null ? "white" : "ghost", view -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(ModelStore.DOWNLOAD)));
                } catch (android.content.ActivityNotFoundException error) {
                    toast("No browser is available to download the model");
                }
            }), buttonParams());
            model.addView(button("CHOOSE MODEL FILE", "ghost", view -> {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*");
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                startActivityForResult(intent, MODEL);
            }), buttonParams());
        } else if (!Brain.bundled(this)) {
            model.addView(button("REMOVE MODEL", "ghost", view -> new AlertDialog.Builder(this)
                .setTitle("Remove AI model")
                .setMessage("Free about 650 MB. The fast on-device models keep working, and you can add the AI model again later.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Remove", (dialog, choice) -> {
                    Brain.reset();
                    ModelStore.remove(this);
                    show("links");
                })
                .show()), buttonParams());
        }
    }

    private interface Opener {
        InputStream open() throws IOException;
    }

    private void installModel(Opener opener, long total, File origin) {
        if (modelProgress != null) return;
        setModelProgress("CHECKING THE MODEL PACK…");
        new Thread(() -> {
            String failure = null;
            try (InputStream stream = opener.open()) {
                if (stream == null) throw new IOException("The file is unavailable");
                Brain.reset();
                ModelStore.install(this, stream, total, (done, all) -> ui.post(() -> setModelProgress(all > 0
                    ? "INSTALLING · " + Math.min(99, done * 100 / all) + "%"
                    : "INSTALLING · " + (done >> 20) + " MB")));
            } catch (IOException | SecurityException error) {
                failure = error.getMessage() == null ? "The model could not be installed" : error.getMessage();
            }
            String problem = failure;
            ui.post(() -> {
                modelProgress = null;
                if (tab.equals("links")) show("links");
                if (problem != null) {
                    new AlertDialog.Builder(this).setTitle("AI model not installed").setMessage(problem).setPositiveButton("OK", null).show();
                } else if (origin != null) {
                    new AlertDialog.Builder(this)
                        .setTitle("AI model installed")
                        .setMessage("Delete " + origin.getName() + " from Downloads to free 574 MB?")
                        .setNegativeButton("Keep", null)
                        .setPositiveButton("Delete", (dialog, choice) -> {
                            if (!origin.delete()) toast("Could not delete " + origin.getName());
                        })
                        .show();
                } else {
                    toast("AI model installed");
                }
            });
        }, "model-install").start();
    }

    private void setModelProgress(String value) {
        if (modelProgress == null && value == null) return;
        modelProgress = value;
        if (modelStatus != null) {
            modelStatus.setText(value);
            modelStatus.setVisibility(View.VISIBLE);
        }
    }

    private long sizeOf(Uri uri) {
        try (android.database.Cursor cursor = getContentResolver().query(uri, new String[]{android.provider.OpenableColumns.SIZE}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getLong(0);
        } catch (RuntimeException ignored) {
        }
        return -1;
    }

    private void judge(LinearLayout box, TextView button, String text) {
        if (text.trim().isEmpty()) return;
        box.removeAllViews();
        button.setEnabled(false);
        button.setText(Brain.installed(this) ? "THINKING…" : "CHECKING…");
        worker.execute(() -> {
            Brain.Judgement judgement = null;
            String failure = null;
            try {
                judgement = Brain.looksLikeLink(text) ? Brain.link(this, text.trim(), true, true) : Brain.message(this, text, true, true);
            } catch (Throwable error) {
                failure = error.getMessage();
            }
            Brain.Judgement done = judgement;
            String problem = failure;
            runOnUiThread(() -> {
                button.setEnabled(true);
                button.setText("CHECK ↗");
                if (done == null) {
                    box.addView(sans("Could not check this" + (problem == null ? "." : ": " + problem), 14, RED));
                    return;
                }
                renderJudgement(box, done);
            });
        });
    }

    private void renderJudgement(LinearLayout box, Brain.Judgement judgement) {
        boolean danger = judgement.level == 2;
        boolean warn = judgement.level == 1;
        int color = danger ? RED : warn ? AMBER : WHITE;
        box.setPadding(dp(16), dp(16), dp(16), dp(16));
        box.setBackground(shape(danger ? 0xFF140505 : 0xFF080808, 18, danger ? 0xFF5B1E1E : LINE));
        DotText verdict = new DotText(this, 4.5f);
        String word = danger ? (judgement.kind.equals("message") ? "SCAM" : "DANGEROUS") : warn ? "SUSPICIOUS" : "LOOKS SAFE";
        verdict.set(new String[]{word + "."}, new int[]{color});
        box.addView(verdict, new LinearLayout.LayoutParams(-1, -2));
        String meta = judgement.kind.equals("link") ? judgement.title + " · SCORE " + judgement.link.score : "MESSAGE";
        TextView metaView = mono(meta, 11, WHITE, false);
        metaView.setPadding(0, dp(12), 0, dp(2));
        box.addView(metaView);
        String engine = (judgement.deep ? "QWEN3.5-0.8B ON THIS PHONE" : "FAST MODELS") + " · RISK "
            + (danger ? "HIGH" : warn ? "ELEVATED" : "LOW");
        TextView engineView = mono(engine, 10, MUTED, false);
        engineView.setPadding(0, 0, 0, dp(8));
        box.addView(engineView);
        if (judgement.explanation != null && !judgement.explanation.isEmpty()) {
            TextView explanation = sans(judgement.explanation, 16, WHITE);
            explanation.setPadding(0, dp(4), 0, dp(8));
            box.addView(explanation);
        }
        if (judgement.advice != null) {
            TextView advice = sans(judgement.advice, 13, WHITE);
            advice.setPadding(dp(12), dp(10), dp(12), dp(10));
            advice.setBackground(shape(0xFF0D0D0D, 10, danger ? 0xFF5B1E1E : LINE));
            LinearLayout.LayoutParams adviceParams = new LinearLayout.LayoutParams(-1, -2);
            adviceParams.bottomMargin = dp(10);
            box.addView(advice, adviceParams);
        }
        if (judgement.reasons.isEmpty()) {
            box.addView(sans("No warning signs found. Stay careful with anything that asks for passwords, OTPs or payment.", 13, MUTED));
        }
        for (String reason : judgement.reasons) box.addView(sans("• " + reason, 13, 0xFFCFCFCF));
        if (judgement.level > 0) {
            if (judgement.kind.equals("link")) {
                Journal.get(this).record("link_flagged", "host", judgement.link.host == null ? judgement.link.url : judgement.link.host,
                    "verdict", Brain.LEVELS[judgement.level], "impersonates", judgement.link.impersonates == null ? JSONObject.NULL : judgement.link.impersonates);
            } else {
                Journal.get(this).record("message_flagged", "app", "Pasted by you", "verdict", Brain.LEVELS[judgement.level], "ai", judgement.deep);
            }
        }
    }

    private void chooseFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(intent, PICK);
    }

    private void confirmFullScan() {
        new AlertDialog.Builder(this)
            .setTitle("Full scan")
            .setMessage("Scan every readable file in shared storage and on SD cards, including large videos and archives. Android keeps other apps' private data out of reach.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Start scan", (dialog, choice) -> {
                if (GuardService.hasFileAccess() && (Build.VERSION.SDK_INT >= 30 || checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED)) {
                    start(this::scanStorage);
                } else if (Build.VERSION.SDK_INT >= 30) {
                    requestAllFiles();
                } else {
                    requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, LEGACY);
                }
            })
            .show();
    }

    private void requestAllFiles() {
        if (Build.VERSION.SDK_INT < 30) {
            requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, LEGACY);
            return;
        }
        try {
            startActivityForResult(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + getPackageName())), ALL_FILES);
        } catch (android.content.ActivityNotFoundException error) {
            startActivityForResult(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION), ALL_FILES);
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code == ALL_FILES && GuardService.hasFileAccess() && GuardService.isRunning()) GuardService.start(this);
        if (code == MODEL && result == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            installModel(() -> getContentResolver().openInputStream(uri), sizeOf(uri), null);
        }
        if (code == PICK && result == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            String name = displayName(uri);
            start(scanner -> {
                try (InputStream stream = getContentResolver().openInputStream(uri)) {
                    if (stream == null) throw new IOException("file unavailable");
                    scanner.file(name, stream);
                } catch (IOException | SecurityException error) {
                    scanner.gap(name, error.getMessage() == null ? "file unavailable" : error.getMessage());
                }
            });
        }
    }

    private String displayName(Uri uri) {
        try (android.database.Cursor cursor = getContentResolver().query(uri, new String[]{android.provider.OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) return cursor.getString(0);
        } catch (RuntimeException ignored) {
        }
        return uri.getLastPathSegment() == null ? uri.toString() : uri.getLastPathSegment();
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        boolean granted = results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED;
        if (code == LEGACY && granted) start(this::scanStorage);
        if (code == LEGACY && granted && GuardService.isRunning()) GuardService.start(this);
        if (tab.equals("shield")) refreshShield();
    }

    private void scanStorage(Scanner scanner) {
        Set<Path> roots = new LinkedHashSet<>();
        roots.add(Environment.getExternalStorageDirectory().toPath());
        if (Build.VERSION.SDK_INT >= 30) {
            for (StorageVolume volume : getSystemService(StorageManager.class).getStorageVolumes()) {
                File directory = volume.getDirectory();
                if (!volume.isPrimary() && directory != null) roots.add(directory.toPath());
            }
        }
        for (Path root : roots) {
            try {
                Files.walkFileTree(root, java.util.Collections.emptySet(), 64, new SimpleFileVisitor<Path>() {
                    @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                        scanner.checkCancelled();
                        if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;
                        try {
                            scanner.file(file.toFile());
                        } catch (IOException | SecurityException error) {
                            scanner.gap(file.toString(), error.getMessage() == null ? "file unavailable" : error.getMessage());
                        }
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult preVisitDirectory(Path path, BasicFileAttributes attrs) {
                        scanner.checkCancelled();
                        String name = path.getFileName() == null ? "" : path.getFileName().toString();
                        if (name.equals(".thumbnails") || name.equals(".Trash")) return FileVisitResult.SKIP_SUBTREE;
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult visitFileFailed(Path path, IOException error) {
                        scanner.checkCancelled();
                        String text = path.toString();
                        if (!text.contains("/Android/data") && !text.contains("/Android/obb")) scanner.gap(text, "cannot read");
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
        cancelled.set(false);
        findings.clear();
        scanState = "RUNNING";
        show("scan");
        scanStatus.setText("Scanning…");
        worker.submit(() -> {
            String message = "Scan complete";
            Scanner scanner = null;
            try {
                scanner = new Scanner(Definitions.get(this), cancelled::get, (verdict, path) -> runOnUiThread(() -> {
                    findings.add(new Finding(verdict, path));
                    if (tab.equals("scan") && findings.size() <= 150) renderFindings();
                }));
                active = scanner;
                work.accept(scanner);
            } catch (CancellationException error) {
                message = "Scan cancelled";
            } catch (Exception error) {
                message = "Scan failed: " + error.getMessage();
            }
            if (scanner != null) {
                Journal.get(this).record("scan_complete", "files", scanner.files, "threats", scanner.matches,
                    "suspicious", scanner.suspicious, "incomplete", scanner.incomplete, "cancelled", message.equals("Scan cancelled"));
            }
            String done = message;
            runOnUiThread(() -> {
                busy = false;
                scanState = done.equals("Scan complete") ? "DONE" : "STOPPED";
                if (tab.equals("scan")) {
                    show("scan");
                    scanStatus.setText(done);
                }
            });
        });
    }

    private void toast(String message) {
        runOnUiThread(() -> android.widget.Toast.makeText(this, message == null ? "Something went wrong" : message, android.widget.Toast.LENGTH_LONG).show());
    }

    private static String ascii(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toUpperCase(Locale.ROOT).toCharArray()) {
            if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || " .,!?-/:'%+".indexOf(c) >= 0) out.append(c);
            else if (out.length() > 0 && out.charAt(out.length() - 1) != ' ') out.append(' ');
            if (out.length() >= 22) break;
        }
        String result = out.toString().trim();
        return result.isEmpty() ? "APP" : result;
    }

    private static String shortPath(String path) {
        String[] parts = path.split("/");
        return parts.length > 3 ? "…/" + parts[parts.length - 2] + "/" + parts[parts.length - 1] : path;
    }

    private static String compact(long seconds) {
        if (seconds < 60) return seconds + "S";
        if (seconds < 3600) return seconds / 60 + "M";
        if (seconds < 86400) return seconds / 3600 + "H";
        return seconds / 86400 + "D";
    }

    private static String human(long bytes) {
        if (bytes < 1024 * 1024) return bytes / 1024 + " KB";
        if (bytes < 1024L * 1024 * 1024) return bytes / (1024 * 1024) + " MB";
        return String.format(Locale.ROOT, "%.1f GB", bytes / 1073741824.0);
    }

    private int dp(float size) {
        return Math.round(size * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable shape(int fill, int radius, int border) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(fill);
        drawable.setCornerRadius(dp(radius));
        if (border != 0) drawable.setStroke(dp(1), border);
        return drawable;
    }

    private LinearLayout panel(boolean corners) {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(18), dp(18), dp(18), dp(18));
        panel.setBackground(shape(PANEL, 24, LINE));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(12);
        body.addView(panel, params);
        return panel;
    }

    private LinearLayout card(boolean threat) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.setBackground(shape(threat ? 0xFF100606 : 0xFF080808, 18, threat ? 0xFF3A1515 : LINE));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(10);
        card.setLayoutParams(params);
        return card;
    }

    private LinearLayout sectionHead(LinearLayout panel, String title) {
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(0, 0, 0, dp(12));
        DotText text = new DotText(this, 3.2f);
        text.set(new String[]{title}, new int[]{WHITE});
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, -2, 1);
        params.rightMargin = dp(10);
        head.addView(text, params);
        panel.addView(head);
        return head;
    }

    private View divider() {
        View line = new View(this);
        line.setBackgroundColor(0xFF242424);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(1));
        params.topMargin = dp(14);
        line.setLayoutParams(params);
        return line;
    }

    private View led(int color) {
        View led = new View(this);
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(color);
        led.setBackground(dot);
        led.setLayoutParams(new LinearLayout.LayoutParams(dp(8), dp(8)));
        return led;
    }

    private View row(int color, String title, String detail, String time) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(12), dp(14), dp(12));
        row.setBackground(shape(0xFF080808, 16, LINE));
        row.addView(led(color));
        LinearLayout words = new LinearLayout(this);
        words.setOrientation(LinearLayout.VERTICAL);
        words.setPadding(dp(12), 0, dp(8), 0);
        words.addView(mono(title, 11, WHITE, true));
        if (detail != null && !detail.isEmpty()) {
            TextView sub = sans(detail, 12, MUTED);
            sub.setMaxLines(2);
            sub.setEllipsize(android.text.TextUtils.TruncateAt.END);
            words.addView(sub);
        }
        row.addView(words, new LinearLayout.LayoutParams(0, -2, 1));
        row.addView(mono(time, 9, 0xFF666666, false));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(8);
        row.setLayoutParams(params);
        return row;
    }

    private View empty(String title, String text) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER);
        box.setPadding(dp(16), dp(22), dp(16), dp(22));
        GradientDrawable dashed = shape(0x00000000, 18, 0);
        dashed.setStroke(dp(1), 0xFF2A2A2A, dp(4), dp(4));
        box.setBackground(dashed);
        DotText head = new DotText(this, 2.6f);
        head.set(new String[]{title}, new int[]{0xFFCFCFCF});
        box.addView(head, new LinearLayout.LayoutParams(dp(26) * Math.max(4, title.length()) / 4, -2));
        TextView sub = mono(text, 10, MUTED, false);
        sub.setGravity(Gravity.CENTER);
        sub.setPadding(0, dp(10), 0, 0);
        box.addView(sub);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(8);
        box.setLayoutParams(params);
        return box;
    }

    private TextView mono(String value, int size, int color, boolean bold) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(size);
        text.setTextColor(color);
        text.setLetterSpacing(0.12f);
        text.setTypeface(Typeface.MONOSPACE, bold ? Typeface.BOLD : Typeface.NORMAL);
        return text;
    }

    private TextView sans(String value, int size, int color) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(size);
        text.setTextColor(color);
        text.setLineSpacing(0, 1.25f);
        text.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        return text;
    }

    private TextView pill(String value, boolean bad) {
        TextView pill = mono(value, 10, bad ? 0xFFFF9B9B : 0xFFCFCFCF, false);
        pill.setPadding(dp(12), dp(6), dp(12), dp(6));
        pill.setBackground(shape(0x00000000, 999, bad ? 0xFF5B1E1E : 0xFF2E2E2E));
        return pill;
    }

    private TextView button(String title, String style, View.OnClickListener click) {
        TextView button = mono(title, 13, WHITE, true);
        button.setGravity(Gravity.CENTER);
        button.setLetterSpacing(0.14f);
        switch (style) {
            case "red":
                button.setBackground(shape(RED, 999, 0));
                break;
            case "white":
                button.setTextColor(Color.BLACK);
                button.setBackground(shape(WHITE, 999, 0));
                break;
            default:
                button.setBackground(shape(0x00000000, 999, 0xFF333333));
                break;
        }
        if (click != null) button.setOnClickListener(click);
        button.setClickable(true);
        button.setFocusable(true);
        return button;
    }

    private TextView small(String title, String style, View.OnClickListener click) {
        TextView button = button(title, style, click);
        button.setTextSize(11);
        button.setPadding(dp(16), 0, dp(16), 0);
        if (style.equals("red")) {
            button.setTextColor(0xFFFF8A8A);
            button.setBackground(shape(0x00000000, 999, 0xFF5B1E1E));
        }
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-2, dp(38));
        params.rightMargin = dp(8);
        button.setLayoutParams(params);
        return button;
    }

    private LinearLayout.LayoutParams buttonParams() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(50));
        params.topMargin = dp(10);
        return params;
    }

    @Override protected void onDestroy() {
        cancelled.set(true);
        worker.shutdownNow();
        super.onDestroy();
    }
}
