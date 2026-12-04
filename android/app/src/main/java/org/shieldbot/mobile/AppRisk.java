package org.shieldbot.mobile;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.provider.Telephony;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class AppRisk {
    static final int DANGEROUS = 80;
    static final int RISKY = 45;
    private static final Set<String> STORES = new HashSet<>(Arrays.asList(
        "com.android.vending", "com.google.android.packageinstaller", "com.sec.android.app.samsungapps",
        "com.huawei.appmarket", "com.xiaomi.market", "com.heytap.market", "com.oppo.market", "com.bbk.appstore",
        "com.amazon.venezia", "org.fdroid.fdroid", "com.aurora.store", "com.oneplus.market", "com.transsion.appstore"));
    private static final int FLAGS = PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS;

    static final class Report {
        String packageName;
        String label;
        String installer;
        String sha256;
        String signature;
        int score;
        long updated;
        final List<String> reasons = new ArrayList<>();

        int level() {
            if (signature != null || score >= DANGEROUS) return 2;
            return score >= RISKY ? 1 : 0;
        }
    }

    private final Context context;
    private final PackageManager packages;
    private final Definitions definitions;

    AppRisk(Context context, Definitions definitions) {
        this.context = context;
        this.packages = context.getPackageManager();
        this.definitions = definitions;
    }

    Report audit(String packageName) throws PackageManager.NameNotFoundException {
        PackageInfo info = Build.VERSION.SDK_INT >= 33
            ? packages.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(FLAGS))
            : packages.getPackageInfo(packageName, FLAGS);
        Report report = evaluate(info, true);
        report.installer = installer(packageName);
        if (info.applicationInfo != null && (info.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) == 0) {
            if (report.installer == null || !STORES.contains(report.installer)) {
                add(report, report.installer == null ? 15 : 10,
                    report.installer == null ? "Installed outside an app store" : "Installed by " + labelOf(report.installer));
            }
        }
        if (info.applicationInfo != null) {
            report.sha256 = hash(info.applicationInfo.sourceDir);
            report.signature = definitions.match(report.sha256);
            if (definitions.isAllowed(report.sha256)) {
                report.score = 0;
                report.reasons.clear();
                report.reasons.add("You allowed this app");
            }
        }
        return report;
    }

    Report auditArchive(String path) {
        PackageInfo info = Build.VERSION.SDK_INT >= 33
            ? packages.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(FLAGS))
            : packages.getPackageArchiveInfo(path, FLAGS);
        if (info == null) return null;
        if (info.applicationInfo != null) {
            info.applicationInfo.sourceDir = path;
            info.applicationInfo.publicSourceDir = path;
        }
        return evaluate(info, false);
    }

    private Report evaluate(PackageInfo info, boolean installed) {
        Report report = new Report();
        report.packageName = info.packageName;
        report.updated = info.lastUpdateTime;
        report.label = info.applicationInfo == null ? info.packageName : String.valueOf(info.applicationInfo.loadLabel(packages));
        Set<String> requested = new HashSet<>();
        if (info.requestedPermissions != null) requested.addAll(Arrays.asList(info.requestedPermissions));
        boolean accessibility = false;
        boolean listener = false;
        if (info.services != null) {
            for (ServiceInfo service : info.services) {
                if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(service.permission)) accessibility = true;
                if ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE".equals(service.permission)) listener = true;
            }
        }
        boolean admin = false;
        if (info.receivers != null) {
            for (android.content.pm.ActivityInfo receiver : info.receivers) {
                if ("android.permission.BIND_DEVICE_ADMIN".equals(receiver.permission)) admin = true;
            }
        }
        boolean overlay = requested.contains("android.permission.SYSTEM_ALERT_WINDOW");
        boolean sms = requested.contains("android.permission.RECEIVE_SMS") || requested.contains("android.permission.READ_SMS");
        boolean smsApp = installed && info.packageName.equals(Telephony.Sms.getDefaultSmsPackage(context));
        boolean internet = requested.contains("android.permission.INTERNET");
        if (accessibility) add(report, 30, "Can read and control the screen (accessibility)");
        if (accessibility && overlay) add(report, 25, "Can draw over other apps while controlling the screen");
        if (sms && !smsApp) add(report, internet ? 35 : 20, internet ? "Reads text messages and can send data online" : "Reads text messages");
        if (admin) add(report, 20, "Asks to become a device administrator");
        if (listener) add(report, 15, "Reads all notifications, including codes");
        if (requested.contains("android.permission.REQUEST_INSTALL_PACKAGES")) add(report, 10, "Can install other apps");
        if (requested.contains("android.permission.READ_CALL_LOG") || requested.contains("android.permission.PROCESS_OUTGOING_CALLS")) {
            add(report, 10, "Reads call history");
        }
        if (requested.contains("android.permission.BIND_DEVICE_ADMIN") || requested.contains("android.permission.WRITE_SECURE_SETTINGS")) {
            add(report, 15, "Requests system-level control");
        }
        if (installed && info.applicationInfo != null && (info.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) == 0
                && packages.getLaunchIntentForPackage(info.packageName) == null && (accessibility || sms || admin || listener)) {
            add(report, 25, "Has no app icon but holds sensitive access");
        }
        return report;
    }

    private String installer(String packageName) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo source = packages.getInstallSourceInfo(packageName);
                String name = source.getInstallingPackageName();
                return name != null ? name : source.getInitiatingPackageName();
            }
            return packages.getInstallerPackageName(packageName);
        } catch (Exception error) {
            return null;
        }
    }

    String labelOf(String packageName) {
        try {
            return String.valueOf(packages.getApplicationLabel(packages.getApplicationInfo(packageName, 0)));
        } catch (PackageManager.NameNotFoundException error) {
            return packageName;
        }
    }

    static String hash(String path) {
        if (path == null) return null;
        MessageDigest digest = Scanner.sha256();
        byte[] buffer = new byte[65536];
        try (InputStream stream = new FileInputStream(path)) {
            int count;
            while ((count = stream.read(buffer)) != -1) digest.update(buffer, 0, count);
            return Scanner.hex(digest.digest());
        } catch (IOException | SecurityException error) {
            return null;
        }
    }

    private static void add(Report report, int weight, String reason) {
        report.score += weight;
        report.reasons.add(reason);
    }

    List<String> userPackages() {
        List<String> names = new ArrayList<>();
        List<ApplicationInfo> apps = Build.VERSION.SDK_INT >= 33
            ? packages.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            : packages.getInstalledApplications(0);
        for (ApplicationInfo app : apps) {
            boolean system = (app.flags & ApplicationInfo.FLAG_SYSTEM) != 0 && (app.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
            if (!system && !app.packageName.equals(context.getPackageName())) names.add(app.packageName);
        }
        return names;
    }
}
