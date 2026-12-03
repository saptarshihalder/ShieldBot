package org.shieldbot.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.IBinder;
import android.os.SystemClock;

import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class ScanService extends Service {
    static volatile boolean running;
    private volatile boolean cancelled;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private NotificationManager notifications;
    private long lastNotification;
    private static final int ID = 20;
    private static final String CHANNEL = "device-scan";

    @Override public void onCreate() {
        super.onCreate();
        notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel(CHANNEL, "Device scans", NotificationManager.IMPORTANCE_LOW));
    }

    private Notification notification(String text) {
        int flags = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), flags);
        PendingIntent cancel = PendingIntent.getService(this, 1, new Intent(this, ScanService.class).setAction("cancel"), flags);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("ShieldBot · Scanning").setContentText(text).setContentIntent(open)
            .setOnlyAlertOnce(true).setOngoing(true).addAction(android.R.drawable.ic_delete, "Cancel scan", cancel).build();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || "cancel".equals(intent.getAction())) {
            cancelled = true;
            if (!running) stopSelf();
            return START_NOT_STICKY;
        }
        if (running) return START_NOT_STICKY;
        startForeground(ID, notification("Starting scan"));
        running = true;
        cancelled = false;
        SharedPreferences prefs = getSharedPreferences("scan", MODE_PRIVATE);
        boolean device = intent.getData() == null;
        String database = device ? "device.sqlite" : "document.sqlite";
        boolean previousResume = prefs.getBoolean("resume", false);
        prefs.edit().putString("database", database).putString("status", "Scanning…").putString("summary", "").putString("path", "")
            .putBoolean("resume", device || previousResume).apply();
        worker.execute(() -> {
            String status = "Scan completed";
            boolean resume = device || previousResume;
            try (DeviceJob job = new DeviceJob(this, database, () -> cancelled, (path, summary, redraw) -> {
                SharedPreferences.Editor editor = prefs.edit().putString("path", path).putString("summary", summary);
                if (redraw) editor.putLong("revision", System.nanoTime());
                editor.apply();
                if (SystemClock.elapsedRealtime() - lastNotification > 2000) {
                    notifications.notify(ID, notification(summary.replace('\n', ' ')));
                    lastNotification = SystemClock.elapsedRealtime();
                }
            })) {
                try {
                    job.run("resume".equals(intent.getAction()), intent.getData());
                    if (device) resume = false;
                } catch (CancellationException error) {
                    job.interrupted();
                    status = "Scan cancelled";
                }
            } catch (Exception error) {
                status = "Scan interrupted · " + error.getMessage();
            } finally {
                prefs.edit().putString("status", status).putString("path", "").putBoolean("resume", resume)
                    .putLong("revision", System.nanoTime()).commit();
                new android.os.Handler(getMainLooper()).post(() -> {
                    running = false;
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                });
            }
        });
        return START_NOT_STICKY;
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override public void onDestroy() {
        cancelled = true;
        worker.shutdown();
        super.onDestroy();
    }
}
