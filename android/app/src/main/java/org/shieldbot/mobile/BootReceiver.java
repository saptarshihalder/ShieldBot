package org.shieldbot.mobile;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) return;
        if (!context.getSharedPreferences(GuardService.PREFS, Context.MODE_PRIVATE).getBoolean("enabled", false)) return;
        try {
            GuardService.start(context);
        } catch (RuntimeException error) {
            Journal.get(context).record("error", "reason", "could not start protection after " + action);
        }
    }
}
