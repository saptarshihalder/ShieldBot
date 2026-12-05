package org.shieldbot.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Parcelable;
import android.provider.Settings;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MessageGuard extends NotificationListenerService {
    private static final Set<String> MESSENGERS = new HashSet<>(Arrays.asList(
        "com.google.android.apps.messaging", "com.samsung.android.messaging", "com.android.mms", "com.android.messaging",
        "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "org.thoughtcrime.securesms", "com.facebook.orca",
        "com.truecaller", "com.google.android.gm", "com.microsoft.office.outlook", "com.instagram.android", "com.viber.voip",
        "jp.naver.line.android", "com.imo.android.imoim", "com.snapchat.android", "com.discord", "com.miui.smsextra"));
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ArrayDeque<Integer> seen = new ArrayDeque<>();
    private final Runnable sleep = () -> worker.execute(() -> Brain.release(120_000));
    private int alertId = 70000;

    static boolean enabled(Context context) {
        String listeners = Settings.Secure.getString(context.getContentResolver(), "enabled_notification_listeners");
        return listeners != null && listeners.contains(new ComponentName(context, MessageGuard.class).flattenToString());
    }

    @Override
    public void onNotificationPosted(StatusBarNotification posted) {
        if (posted == null || getPackageName().equals(posted.getPackageName())) return;
        Notification notification = posted.getNotification();
        if (notification == null || (notification.flags & Notification.FLAG_GROUP_SUMMARY) != 0 || posted.isOngoing()) return;
        boolean messenger = MESSENGERS.contains(posted.getPackageName())
            || Notification.CATEGORY_MESSAGE.equals(notification.category) || Notification.CATEGORY_EMAIL.equals(notification.category);
        if (!messenger) return;
        String text = text(notification.extras);
        if (text.trim().length() < 12) return;
        int key = (posted.getPackageName() + "\n" + text).hashCode();
        synchronized (seen) {
            if (seen.contains(key)) return;
            seen.addLast(key);
            if (seen.size() > 300) seen.removeFirst();
        }
        String source = posted.getPackageName();
        worker.execute(() -> inspect(source, text));
    }

    private static String text(Bundle extras) {
        if (extras == null) return "";
        StringBuilder out = new StringBuilder();
        Parcelable[] messages = extras.getParcelableArray(Notification.EXTRA_MESSAGES);
        if (messages != null && messages.length > 0) {
            Parcelable last = messages[messages.length - 1];
            if (last instanceof Bundle) {
                CharSequence body = ((Bundle) last).getCharSequence("text");
                if (body != null) out.append(body);
            }
        }
        if (out.length() == 0) {
            CharSequence big = extras.getCharSequence(Notification.EXTRA_BIG_TEXT);
            CharSequence plain = extras.getCharSequence(Notification.EXTRA_TEXT);
            if (big != null) out.append(big);
            else if (plain != null) out.append(plain);
        }
        return out.toString();
    }

    private void inspect(String source, String text) {
        try {
            Brain.Judgement quick = Brain.message(this, text, false, false);
            SharedPreferences prefs = getSharedPreferences("messages", MODE_PRIVATE);
            prefs.edit().putLong("checked", prefs.getLong("checked", 0) + 1).apply();
            if (quick.level == 0) return;
            Brain.Judgement verdict = Brain.installed(this) ? Brain.message(this, text, true, true) : quick;
            handler.removeCallbacks(sleep);
            handler.postDelayed(sleep, 150_000);
            if (verdict.level == 0) return;
            String app = label(source);
            Journal.get(this).record("message_flagged", "app", app, "verdict", Brain.LEVELS[verdict.level],
                "reasons", String.join("; ", verdict.reasons), "ai", verdict.deep);
            prefs.edit().putLong("flagged", prefs.getLong("flagged", 0) + 1).apply();
            if (verdict.level < 2) return;
            String body = (verdict.explanation != null && !verdict.explanation.isEmpty() ? verdict.explanation + " " : "")
                + (verdict.advice != null ? verdict.advice : "Do not tap its links, call its numbers or reply.");
            alert("Likely scam message in " + app, body);
        } catch (Throwable ignored) {
        }
    }

    private String label(String packageName) {
        try {
            return String.valueOf(getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(packageName, 0)));
        } catch (Exception error) {
            return packageName;
        }
    }

    private void alert(String title, String body) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel("alerts", "Threat alerts", NotificationManager.IMPORTANCE_HIGH);
        channel.enableLights(true);
        channel.setLightColor(Color.RED);
        manager.createNotificationChannel(channel);
        Intent intent = new Intent(this, MainActivity.class).putExtra("tab", "links").addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int id = alertId++;
        Notification notification = new Notification.Builder(this, "alerts")
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(new Notification.BigTextStyle().bigText(body))
            .setColor(Color.rgb(255, 45, 45))
            .setCategory(Notification.CATEGORY_ERROR)
            .setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(this, id, intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
            .build();
        manager.notify(id, notification);
    }

    @Override
    public void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
