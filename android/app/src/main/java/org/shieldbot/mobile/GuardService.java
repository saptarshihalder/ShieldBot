package org.shieldbot.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ChangedPackages;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.FileObserver;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Process;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class GuardService extends Service {
    static final String PREFS = "guard";
    private static final String CHANNEL_STATUS = "status";
    private static final String CHANNEL_ALERTS = "alerts";
    private static final int ONGOING = 1;
    private static final int MASK = FileObserver.CLOSE_WRITE | FileObserver.MOVED_TO | FileObserver.CREATE | FileObserver.DELETE_SELF;
    private static final int IS_DIR = 0x40000000;
    private static final String[] ROOTS = {
        "Download", "Documents", "Bluetooth", "WhatsApp/Media", "Telegram",
        "Android/media/com.whatsapp/WhatsApp/Media", "Android/media/com.whatsapp.w4b/WhatsApp Business/Media",
        "Android/media/org.telegram.messenger/Telegram", "Android/media/org.telegram.messenger.web/Telegram",
        "Android/media/org.thunderdog.challegram", "Android/media/com.discord", "Android/media/com.Slack",
    };
    private static volatile boolean running;
    private final Map<String, FileObserver> observers = new HashMap<>();
    private final Map<String, Runnable> pending = new HashMap<>();
    private final Map<String, String> seen = new LinkedHashMap<String, String>(256, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
            return size() > 4096;
        }
    };
    private HandlerThread thread;
    private Handler handler;
    private SharedPreferences prefs;
    private Scanner scanner;
    private AppRisk apps;
    private Journal journal;
    private long lastStatus;
    private int alertId = 100;
    private final BroadcastReceiver packages = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            Uri data = intent.getData();
            if (data == null || intent.getBooleanExtra(Intent.EXTRA_REPLACING, false) && Intent.ACTION_PACKAGE_ADDED.equals(intent.getAction())) {
                return;
            }
            String name = data.getSchemeSpecificPart();
            boolean update = Intent.ACTION_PACKAGE_REPLACED.equals(intent.getAction());
            handler.post(() -> checkApp(name, update));
        }
    };

    static boolean isRunning() {
        return running;
    }

    static void start(Context context) {
        context.getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean("enabled", true).apply();
        Intent intent = new Intent(context, GuardService.class);
        if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent);
        else context.startService(intent);
    }

    static void stop(Context context) {
        context.getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean("enabled", false).apply();
        context.stopService(new Intent(context, GuardService.class));
    }

    static boolean hasFileAccess() {
        return Build.VERSION.SDK_INT < 30 || Environment.isExternalStorageManager();
    }

    @Override public void onCreate() {
        super.onCreate();
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        journal = Journal.get(this);
        channels();
        foreground("Starting protection…");
        running = true;
        thread = new HandlerThread("shieldbot-guard", Process.THREAD_PRIORITY_BACKGROUND);
        thread.start();
        handler = new Handler(thread.getLooper());
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);
        filter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        filter.addDataScheme("package");
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(packages, filter, null, handler, RECEIVER_NOT_EXPORTED);
        else registerReceiver(packages, filter, null, handler);
        handler.post(this::boot);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        foreground(status());
        if (handler != null) handler.post(this::watch);
        return START_STICKY;
    }

    @Override public void onDestroy() {
        running = false;
        unregisterReceiver(packages);
        for (FileObserver observer : observers.values()) observer.stopWatching();
        observers.clear();
        if (thread != null) thread.quitSafely();
        if (prefs.getBoolean("enabled", false)) journal.record("protection_interrupted");
        else journal.record("protection_stopped");
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) {
        return null;
    }

    private void boot() {
        try {
            Definitions definitions = Definitions.get(this);
            scanner = new Scanner(definitions, () -> false, (verdict, path) -> { });
            apps = new AppRisk(this, definitions);
        } catch (Exception error) {
            journal.record("error", "reason", "definitions unavailable");
            return;
        }
        prefs.edit().putLong("started", System.currentTimeMillis()).apply();
        journal.record("protection_started", "file_access", hasFileAccess());
        watch();
        catchUp();
        if (prefs.getInt("rules", 0) < 2) {
            getSharedPreferences("apps", MODE_PRIVATE).edit().clear().apply();
            prefs.edit().putInt("rules", 2).remove("full_audit").apply();
        }
        if (System.currentTimeMillis() - prefs.getLong("full_audit", 0) > 24L * 3600 * 1000) auditAll();
        handler.postDelayed(this::periodic, 6L * 3600 * 1000);
    }

    private void periodic() {
        catchUp();
        if (System.currentTimeMillis() - prefs.getLong("full_audit", 0) > 24L * 3600 * 1000) auditAll();
        handler.postDelayed(this::periodic, 6L * 3600 * 1000);
    }

    private void watch() {
        if (scanner == null || !hasFileAccess()) {
            foreground(status());
            return;
        }
        File storage = Environment.getExternalStorageDirectory();
        for (String root : ROOTS) observeTree(new File(storage, root), 0);
        foreground(status());
    }

    private void observeTree(File directory, int depth) {
        if (observers.size() >= 600 || !directory.isDirectory() || directory.getName().startsWith(".") && depth > 0) return;
        String key = directory.getAbsolutePath();
        if (!observers.containsKey(key)) {
            FileObserver observer = observer(directory);
            observer.startWatching();
            observers.put(key, observer);
        }
        if (depth >= 4) return;
        File[] children = directory.listFiles(File::isDirectory);
        if (children != null) for (File child : children) observeTree(child, depth + 1);
    }

    @SuppressWarnings("deprecation")
    private FileObserver observer(File directory) {
        String base = directory.getAbsolutePath();
        if (Build.VERSION.SDK_INT >= 29) {
            return new FileObserver(directory, MASK) {
                @Override public void onEvent(int event, String path) {
                    changed(base, event, path);
                }
            };
        }
        return new FileObserver(base, MASK) {
            @Override public void onEvent(int event, String path) {
                changed(base, event, path);
            }
        };
    }

    private void changed(String base, int event, String name) {
        if ((event & FileObserver.DELETE_SELF) != 0) {
            handler.post(() -> {
                FileObserver gone = observers.remove(base);
                if (gone != null) gone.stopWatching();
            });
            return;
        }
        if (name == null) return;
        File file = new File(base, name);
        if ((event & IS_DIR) != 0) {
            handler.post(() -> observeTree(file, 1));
            return;
        }
        if ((event & FileObserver.CREATE) != 0 || ignored(name)) return;
        handler.post(() -> {
            String key = file.getAbsolutePath();
            Runnable previous = pending.remove(key);
            if (previous != null) handler.removeCallbacks(previous);
            Runnable task = () -> {
                pending.remove(key);
                scan(file);
            };
            pending.put(key, task);
            handler.postDelayed(task, 1200);
        });
    }

    private static boolean ignored(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.startsWith(".") || lower.endsWith(".tmp") || lower.endsWith(".part") || lower.endsWith(".crdownload")
            || lower.endsWith(".download") || lower.endsWith(".opdownload") || lower.contains(".pending-") || lower.endsWith(".nomedia");
    }

    void scan(File file) {
        if (!file.isFile()) return;
        String identity = file.length() + ":" + file.lastModified();
        if (identity.equals(seen.get(file.getAbsolutePath()))) return;
        Scanner.Verdict verdict;
        try {
            verdict = scanner.file(file);
        } catch (Exception error) {
            return;
        }
        seen.put(file.getAbsolutePath(), identity);
        bump("files");
        if (Scanner.extension(file.getName()).equals("apk") || verdict.kind.equals("android app")) {
            AppRisk.Report report = apps.auditArchive(file.getAbsolutePath());
            if (report != null && report.score > 0) {
                verdict.score += report.score;
                verdict.reasons.addAll(report.reasons);
                if (verdict.reasons.isEmpty()) verdict.reasons.add("Android app file");
            }
        }
        if (scanner.allowed(verdict.sha256)) return;
        if (verdict.level() == 2) {
            try {
                Vault.get(this).isolate(file, verdict);
                bump("threats");
                alert("Threat quarantined", file.getName() + " · " + verdict.explain(), "vault", null);
            } catch (Exception error) {
                journal.record("quarantine_failed", "path", file.getAbsolutePath(), "reason", String.valueOf(error.getMessage()));
                alert("Threat found — delete it", file.getName() + " · " + verdict.explain(), "scan", file.getAbsolutePath());
            }
        } else if (verdict.level() == 1) {
            journal.record("suspicious", "path", file.getAbsolutePath(), "score", verdict.score, "reason", verdict.explain());
            bump("suspicious");
            alert("Check this file before opening", file.getName() + " · " + verdict.explain(), "scan", file.getAbsolutePath());
        }
        long now = System.currentTimeMillis();
        if (now - lastStatus > 30000) {
            lastStatus = now;
            foreground(status());
        }
    }

    private void catchUp() {
        if (apps == null) return;
        PackageManager manager = getPackageManager();
        int boot = Settings.Global.getInt(getContentResolver(), Settings.Global.BOOT_COUNT, 0);
        int sequence = prefs.getInt("boot", -1) == boot ? prefs.getInt("sequence", 0) : 0;
        boolean first = !prefs.contains("sequence");
        ChangedPackages changed = manager.getChangedPackages(sequence);
        if (changed == null) return;
        for (String name : changed.getPackageNames()) {
            if (first) report(name);
            else checkApp(name, true);
        }
        prefs.edit().putInt("boot", boot).putInt("sequence", changed.getSequenceNumber()).apply();
    }

    private void auditAll() {
        if (apps == null) return;
        int risky = 0;
        int deep = 0;
        List<String> names = apps.userPackages();
        for (String name : names) {
            AppRisk.Report report = report(name);
            if (report != null && report.level() > 0) risky++;
            if (report != null && report.usedQwen) deep++;
        }
        prefs.edit().putLong("full_audit", System.currentTimeMillis()).putInt("apps_total", names.size()).putInt("apps_risky", risky).putInt("apps_deep", deep).apply();
        journal.record("apps_audited", "apps", names.size(), "flagged", risky);
    }

    AppRisk.Report report(String name) {
        try {
            AppRisk.Report report = apps.audit(name);
            store(report);
            return report;
        } catch (PackageManager.NameNotFoundException error) {
            getSharedPreferences("apps", MODE_PRIVATE).edit().remove(name).apply();
            return null;
        }
    }

    private void checkApp(String name, boolean update) {
        if (apps == null || name.equals(getPackageName())) return;
        AppRisk.Report report = report(name);
        if (report == null) return;
        bump("apps");
        journal.record(update ? "app_updated" : "app_installed", "package", name, "label", report.label, "score", report.score);
        if (report.level() == 0) return;
        SharedPreferences alerted = getSharedPreferences("alerted", MODE_PRIVATE);
        String key = report.version + ":" + report.level() + ":" + report.signature;
        if (key.equals(alerted.getString(name, null))) return;
        alerted.edit().putString(name, key).apply();
        String title = report.level() == 2 ? "Dangerous app: " + report.label
            : (update ? "Review updated app: " : "Review new app: ") + report.label;
        String body = report.signature != null ? "Matches " + report.signature + " in ShieldBot's definitions" : String.join(" · ", report.reasons);
        journal.record("app_flagged", "package", name, "label", report.label, "score", report.score, "reason", body);
        alert(title, body, "apps", name);
    }

    static void store(Context context, AppRisk.Report report) {
        SharedPreferences store = context.getSharedPreferences("apps", MODE_PRIVATE);
        if (report.level() == 0) {
            store.edit().remove(report.packageName).apply();
            return;
        }
        try {
            JSONObject json = new JSONObject();
            json.put("package", report.packageName);
            json.put("label", report.label);
            json.put("score", report.score);
            json.put("level", report.level());
            json.put("signature", report.signature == null ? JSONObject.NULL : report.signature);
            json.put("installer", report.installer == null ? JSONObject.NULL : report.installer);
            json.put("sha256", report.sha256 == null ? JSONObject.NULL : report.sha256);
            json.put("reasons", new JSONArray(report.reasons));
            json.put("time", System.currentTimeMillis());
            store.edit().putString(report.packageName, json.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    private void store(AppRisk.Report report) {
        store(this, report);
    }

    private void bump(String counter) {
        prefs.edit().putLong(counter, prefs.getLong(counter, 0) + 1).putLong("last_event", System.currentTimeMillis()).apply();
    }

    private String status() {
        if (!hasFileAccess()) return "Watching new apps · allow all-files access to protect downloads";
        return "Real-time protection on · " + prefs.getLong("files", 0) + " files checked · " + observers.size() + " folders";
    }

    private void channels() {
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel status = new NotificationChannel(CHANNEL_STATUS, "Protection status", NotificationManager.IMPORTANCE_MIN);
        status.setShowBadge(false);
        NotificationChannel alerts = new NotificationChannel(CHANNEL_ALERTS, "Threat alerts", NotificationManager.IMPORTANCE_HIGH);
        alerts.enableLights(true);
        alerts.setLightColor(Color.RED);
        manager.createNotificationChannel(status);
        manager.createNotificationChannel(alerts);
    }

    private PendingIntent open(String tab, String subject, int code) {
        Intent intent = new Intent(this, MainActivity.class).putExtra("tab", tab).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        if (subject != null) intent.putExtra("subject", subject);
        return PendingIntent.getActivity(this, code, intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private void foreground(String text) {
        Notification notification = new Notification.Builder(this, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("ShieldBot")
            .setContentText(text)
            .setColor(Color.rgb(255, 45, 45))
            .setOngoing(true)
            .setShowWhen(false)
            .setContentIntent(open("shield", null, 0))
            .build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(ONGOING, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(ONGOING, notification);
    }

    private void alert(String title, String body, String tab, String subject) {
        int id = alertId++;
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(new Notification.BigTextStyle().bigText(body))
            .setColor(Color.rgb(255, 45, 45))
            .setCategory(Notification.CATEGORY_ERROR)
            .setAutoCancel(true)
            .setContentIntent(open(tab, subject, id));
        if ("apps".equals(tab) && subject != null) {
            Intent remove = new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + subject));
            builder.addAction(new Notification.Action.Builder(null, "Uninstall",
                PendingIntent.getActivity(this, id + 50000, remove, PendingIntent.FLAG_IMMUTABLE)).build());
        }
        getSystemService(NotificationManager.class).notify(id, builder.build());
    }

    static List<JSONObject> flaggedApps(Context context) {
        List<JSONObject> items = new ArrayList<>();
        for (Object value : context.getSharedPreferences("apps", MODE_PRIVATE).getAll().values()) {
            try {
                items.add(new JSONObject(String.valueOf(value)));
            } catch (Exception ignored) {
            }
        }
        items.sort((a, b) -> Integer.compare(b.optInt("score"), a.optInt("score")));
        return items;
    }
}
