package org.shieldbot.mobile;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.provider.Settings;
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
    private static final Set<String> SIDELOADERS = new HashSet<>(Arrays.asList(
        "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "org.telegram.messenger.web", "com.android.chrome",
        "org.mozilla.firefox", "com.brave.browser", "com.microsoft.emmx", "com.opera.browser", "com.UCMobile.intl",
        "com.sec.android.app.sbrowser", "com.google.android.apps.nbu.files", "com.android.documentsui", "com.mi.android.globalFileexplorer",
        "com.sec.android.app.myfiles", "com.android.bluetooth", "com.lenovo.anyshare.gps", "com.discord", "com.facebook.orca"));
    private static final int FLAGS = PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS;

    static final class Report {
        String packageName;
        String label;
        String installer;
        String sha256;
        String signature;
        String version;
        boolean trusted;
        boolean usedQwen;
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
        Report report = new Report();
        report.packageName = info.packageName;
        report.updated = info.lastUpdateTime;
        report.version = info.lastUpdateTime + ":" + info.versionName;
        report.label = info.applicationInfo == null ? packageName : String.valueOf(info.applicationInfo.loadLabel(packages));
        report.installer = installer(packageName);
        boolean system = info.applicationInfo != null && (info.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        report.trusted = system || (report.installer != null && STORES.contains(report.installer));
        if (info.applicationInfo != null) {
            report.sha256 = hash(info.applicationInfo.sourceDir);
            report.signature = definitions.match(report.sha256);
        }
        if (report.trusted) return report;
        Access access = installedAccess(info);
        score(report, access, true);
        model(report, info);
        if (report.installer == null) {
            add(report, 15, "Installed from an APK file, not an app store");
        } else if (SIDELOADERS.contains(report.installer)) {
            add(report, 20, "Installed from a file opened in " + labelOf(report.installer));
        } else {
            add(report, 10, "Installed by " + labelOf(report.installer));
        }
        if (report.score <= 20) {
            report.score = 0;
            report.reasons.clear();
        }
        if (definitions.isAllowed(report.sha256)) {
            report.score = 0;
            report.reasons.clear();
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
        Report report = new Report();
        report.packageName = info.packageName;
        report.label = info.applicationInfo == null ? info.packageName : String.valueOf(info.applicationInfo.loadLabel(packages));
        score(report, declaredAccess(info), false);
        model(report, info);
        return report;
    }

    private void model(Report report, PackageInfo info) {
        try {
            List<String> requested = info.requestedPermissions == null ? new ArrayList<>() : Arrays.asList(info.requestedPermissions);
            Brain.Judgement verdict = Brain.app(context, requested);
            report.usedQwen = verdict.deep;
            if (verdict.level == 0) return;
            List<String> pattern = verdict.reasons;
            String detail = pattern.isEmpty() ? "" : " (" + String.join(", ", pattern.subList(0, Math.min(2, pattern.size()))) + ")";
            String source = verdict.deep ? "Cortex + Qwen" : "Cortex";
            add(report, verdict.level == 2 ? 25 : 10, source + " flagged the requested permission pattern" + detail);
        } catch (Exception | LinkageError ignored) {
        }
    }

    private static final class Access {
        boolean accessibility;
        boolean accessibilityOn;
        boolean listener;
        boolean listenerOn;
        boolean admin;
        boolean adminOn;
        boolean overlay;
        boolean sms;
        boolean internet;
        boolean installs;
        boolean calls;
        boolean hidden;
    }

    private Access declaredAccess(PackageInfo info) {
        Access access = new Access();
        Set<String> requested = new HashSet<>();
        if (info.requestedPermissions != null) requested.addAll(Arrays.asList(info.requestedPermissions));
        if (info.services != null) {
            for (ServiceInfo service : info.services) {
                if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(service.permission)) access.accessibility = true;
                if ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE".equals(service.permission)) access.listener = true;
            }
        }
        if (info.receivers != null) {
            for (android.content.pm.ActivityInfo receiver : info.receivers) {
                if ("android.permission.BIND_DEVICE_ADMIN".equals(receiver.permission)) access.admin = true;
            }
        }
        access.overlay = requested.contains("android.permission.SYSTEM_ALERT_WINDOW");
        access.sms = requested.contains("android.permission.RECEIVE_SMS") || requested.contains("android.permission.READ_SMS");
        access.internet = requested.contains("android.permission.INTERNET");
        access.installs = requested.contains("android.permission.REQUEST_INSTALL_PACKAGES");
        access.calls = requested.contains("android.permission.READ_CALL_LOG");
        return access;
    }

    private Access installedAccess(PackageInfo info) {
        Access access = declaredAccess(info);
        access.sms = granted(info, "android.permission.RECEIVE_SMS") || granted(info, "android.permission.READ_SMS");
        access.calls = granted(info, "android.permission.READ_CALL_LOG");
        if (info.packageName.equals(Telephony.Sms.getDefaultSmsPackage(context))) access.sms = false;
        String services = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        access.accessibilityOn = services != null && services.contains(info.packageName + "/");
        String listeners = Settings.Secure.getString(context.getContentResolver(), "enabled_notification_listeners");
        access.listenerOn = listeners != null && listeners.contains(info.packageName + "/");
        DevicePolicyManager policy = context.getSystemService(DevicePolicyManager.class);
        if (policy != null && policy.getActiveAdmins() != null) {
            for (ComponentName admin : policy.getActiveAdmins()) access.adminOn |= admin.getPackageName().equals(info.packageName);
        }
        access.hidden = packages.getLaunchIntentForPackage(info.packageName) == null;
        return access;
    }

    private static boolean granted(PackageInfo info, String permission) {
        if (info.requestedPermissions == null || info.requestedPermissionsFlags == null) return false;
        for (int i = 0; i < info.requestedPermissions.length; i++) {
            if (permission.equals(info.requestedPermissions[i])) {
                return (info.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
            }
        }
        return false;
    }

    private static void score(Report report, Access access, boolean installed) {
        if (installed) {
            if (access.accessibilityOn) add(report, 35, "Is reading and controlling your screen (accessibility is on)");
            else if (access.accessibility) add(report, 10, "Can ask to read and control your screen");
            if (access.accessibilityOn && access.overlay) add(report, 20, "Can also draw over other apps, a banking-trojan pattern");
            if (access.sms) add(report, access.internet ? 30 : 20, access.internet ? "Has access to your text messages and the internet" : "Has access to your text messages");
            if (access.adminOn) add(report, 30, "Is a device administrator, which makes it hard to remove");
            else if (access.admin) add(report, 10, "Can ask to become a device administrator");
            if (access.listenerOn) add(report, 20, "Reads all your notifications, including one-time codes");
            if (access.installs) add(report, 10, "Can install other apps");
            if (access.calls) add(report, 10, "Has access to your call history");
            if (access.hidden && (access.accessibilityOn || access.sms || access.adminOn || access.listenerOn)) {
                add(report, 25, "Has no app icon but holds sensitive access");
            }
        } else {
            if (access.accessibility) add(report, 25, "Asks to read and control the screen");
            if (access.accessibility && access.overlay) add(report, 20, "Also asks to draw over other apps, a banking-trojan pattern");
            if (access.sms) add(report, access.internet ? 35 : 20, access.internet ? "Asks to read text messages and use the internet" : "Asks to read text messages");
            if (access.admin) add(report, 15, "Asks to become a device administrator");
            if (access.listener) add(report, 10, "Asks to read all notifications");
            if (access.installs) add(report, 10, "Can install other apps");
        }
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
