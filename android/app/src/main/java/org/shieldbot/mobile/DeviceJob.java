package org.shieldbot.mobile;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.system.Os;
import android.system.StructStat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.function.BooleanSupplier;

final class DeviceJob implements AutoCloseable {
    interface Listener {
        void update(String path, String summary, boolean redraw);
    }

    final SQLiteDatabase db;
    private final Context context;
    private final BooleanSupplier cancelled;
    private final Listener listener;
    private final Scanner scanner;
    private JSONArray findings = new JSONArray();
    private long files, members, bytes, matches, gaps, pendingBytes;
    private long updated, committed;
    private String current = "";
    private String selectedDigest = "";
    private boolean dirty;
    private boolean transaction;

    DeviceJob(Context context, String database, BooleanSupplier cancelled, Listener listener) throws Exception {
        this.context = context;
        this.cancelled = cancelled;
        this.listener = listener;
        JSONObject pack;
        try (InputStream in = context.getAssets().open("baseline.json")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            pack = new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
        }
        scanner = new Scanner(pack, cancelled, (title, detail) ->
            findings.put(new JSONArray().put(title).put(detail)));
        scanner.progress = n -> {
            pendingBytes = n;
            update(false);
        };
        db = context.openOrCreateDatabase(database, Context.MODE_PRIVATE, null);
        db.enableWriteAheadLogging();
        db.execSQL("create table if not exists job(active integer, version integer)");
        db.execSQL("create table if not exists files(id text primary key, stamp text, bytes integer, members integer, results text, seen integer, path text, sha256 text)");
        db.execSQL("create table if not exists dirs(path text primary key, done integer)");
        db.execSQL("create index if not exists pending on dirs(done)");
        db.execSQL("create table if not exists report(kind text, detail text, location text, n integer, primary key(kind,location))");
    }

    static List<String[]> report(Context context, String database) {
        List<String[]> rows = new ArrayList<>();
        File path = context.getDatabasePath(database);
        if (!path.exists()) return rows;
        try (SQLiteDatabase read = SQLiteDatabase.openDatabase(path.getPath(), null, SQLiteDatabase.OPEN_READONLY)) {
            for (String group : new String[]{"=", "!="}) {
                try (Cursor cursor = read.rawQuery("select kind,detail,n from report where kind " + group +
                        " 'Signature match' order by n desc,detail limit 100", null)) {
                    while (cursor.moveToNext()) rows.add(new String[]{cursor.getString(0), cursor.getString(1) +
                        (cursor.getLong(2) > 1 ? "\n" + cursor.getLong(2) + " occurrences" : "")});
                }
            }
        } catch (android.database.sqlite.SQLiteException ignored) {}
        return rows;
    }

    private void begin() {
        db.beginTransactionNonExclusive();
        transaction = true;
        committed = android.os.SystemClock.elapsedRealtime();
    }

    private void flush() {
        db.setTransactionSuccessful();
        db.endTransaction();
        transaction = false;
    }

    private void update(boolean force) {
        long now = android.os.SystemClock.elapsedRealtime();
        if (!force && now - updated < 650) return;
        if (transaction && (force || now - committed > 1200)) {
            flush();
            begin();
        }
        String summary = files + " files · " + members + " archive members\n" + matches + " matches · " + gaps +
            " incomplete\n" + (bytes + pendingBytes) + " bytes · Definitions v" + scanner.version;
        if (!selectedDigest.isEmpty()) summary += "\nSHA-256 " + selectedDigest;
        listener.update(current, summary, dirty || force);
        dirty = false;
        updated = now;
    }

    private void record(String kind, String detail, String location) {
        db.execSQL("insert or ignore into report values(?,?,?,0)", new Object[]{kind,detail,location});
        db.execSQL("update report set n=n+1 where kind=? and location=?", new Object[]{kind,location});
        if (kind.equals("Signature match")) matches++; else gaps++;
        dirty = true;
    }

    private void unavailable(Path path, String reason) {
        record("Incomplete · " + reason, path.toString(), String.valueOf(path.getParent()));
    }

    private void apply(JSONArray results, Path path, String label) throws Exception {
        for (int i = 0; i < results.length(); i++) {
            JSONArray row = results.getJSONArray(i);
            String title = row.getString(0), detail = row.getString(1);
            if (!label.isEmpty()) detail += "\n" + label;
            record(title, detail, title.equals("Signature match") ? detail : String.valueOf(path.getParent()));
        }
    }

    private void file(Path path, String label) throws Exception {
        for (int attempt = 0; attempt < 2; attempt++) {
            StructStat stat = Os.lstat(path.toString());
            String id = stat.st_ino == 0 ? path.toString() : stat.st_dev + "/" + stat.st_ino;
            String stamp = stamp(path, stat);
            try (Cursor row = db.rawQuery("select stamp,bytes,members,results,seen from files where id=?", new String[]{id})) {
                if (row.moveToFirst()) {
                    if (row.getInt(4) == 1) return;
                    if (stamp.equals(row.getString(0))) {
                        JSONArray events = new JSONArray(row.getString(3));
                        boolean retry = false;
                        for (int i = 0; i < events.length(); i++)
                            retry |= !events.getJSONArray(i).getString(0).equals("Signature match");
                        if (!retry) {
                            files++;
                            bytes += row.getLong(1);
                            members += row.getLong(2);
                            apply(events, path, label);
                            db.execSQL("update files set seen=1 where id=?", new Object[]{id});
                            return;
                        }
                    }
                }
            }
            long beforeBytes = scanner.bytesRead, beforeMembers = scanner.members;
            findings = new JSONArray();
            try (InputStream in = Channels.newInputStream(Files.newByteChannel(path,
                    StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
                scanner.file(path.toString(), in);
            }
            StructStat after = Os.lstat(path.toString());
            long read = scanner.bytesRead - beforeBytes;
            if (stat.st_dev != after.st_dev || stat.st_ino != after.st_ino ||
                    !stamp.equals(stamp(path, after)) || read != stat.st_size) {
                if (attempt == 0) continue;
                throw new IOException("File changed during scan");
            }
            long entries = scanner.members - beforeMembers;
            db.execSQL("insert or replace into files values(?,?,?,?,?,1,?,?)",
                new Object[]{id, stamp, read, entries, findings.toString(), path.toString(), scanner.lastDigest});
            apply(findings, path, label);
            bytes += read;
            members += entries;
            files++;
            return;
        }
    }

    private static String stamp(Path path, StructStat stat) throws IOException {
        return stat.st_size + "/" + Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS) + "/" + stat.st_ctime;
    }

    private void visit(Path path, String label) throws Exception {
        scanner.checkCancelled();
        current = path.toString();
        pendingBytes = 0;
        update(false);
        try {
            java.nio.file.attribute.BasicFileAttributes info = Files.readAttributes(path,
                    java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (info.isDirectory()) db.execSQL("insert or ignore into dirs values(?,0)", new Object[]{current});
            else if (info.isRegularFile()) file(path, label);
        } catch (IOException | SecurityException | android.system.ErrnoException error) {
            unavailable(path, error instanceof java.nio.file.AccessDeniedException ? "Access denied" :
                error instanceof java.nio.file.NoSuchFileException ? "File disappeared" : error.getClass().getSimpleName() +
                (error instanceof IOException && "File changed during scan".equals(error.getMessage()) ? " · File changed during scan" : ""));
        } finally {
            pendingBytes = 0;
        }
    }

    private Set<Path> roots() {
        Set<Path> roots = new LinkedHashSet<>();
        roots.add(Environment.getExternalStorageDirectory().toPath());
        if (Build.VERSION.SDK_INT >= 30) {
            StorageManager manager = context.getSystemService(StorageManager.class);
            for (StorageVolume volume : manager.getStorageVolumes()) {
                File root = volume.getDirectory();
                if (root != null && !volume.isPrimary()) roots.add(root.toPath());
            }
        } else {
            for (File dir : context.getExternalFilesDirs(null)) {
                if (dir == null) continue;
                String suffix = "/Android/data/" + context.getPackageName() + "/files";
                if (dir.getPath().endsWith(suffix)) roots.add(new File(dir.getPath().substring(0, dir.getPath().length()-suffix.length())).toPath());
            }
        }
        return roots;
    }

    void run(boolean resume, Uri single) throws Exception {
        begin();
        if (resume) {
            try (Cursor state = db.rawQuery("select active,version from job", null)) {
                if (!state.moveToFirst() || state.getInt(0) != 1 || state.getInt(1) != scanner.version)
                    throw new IOException("Start a fresh scan with the current definitions");
            }
        } else db.execSQL("delete from files");
        db.execSQL("delete from job");
        db.execSQL("insert into job values(?,?)", new Object[]{single == null ? 1 : 0, scanner.version});
        db.execSQL("delete from report");
        db.execSQL("delete from dirs");
        db.execSQL("update files set seen=0");
        flush();
        begin();
        if (single != null) {
            current = single.toString();
            try (InputStream in = context.getContentResolver().openInputStream(single)) {
                if (in == null) throw new IOException("Document unavailable");
                scanner.file(current, in);
                selectedDigest = scanner.lastDigest;
                files = scanner.files;
                bytes = scanner.bytesRead;
                members = scanner.members;
                apply(findings, new File("Document").toPath(), "");
            }
        } else {
            for (ApplicationInfo app : context.getPackageManager().getInstalledApplications(0)) {
                if (app.sourceDir != null) visit(new File(app.sourceDir).toPath(), app.packageName);
                if (app.splitSourceDirs != null)
                    for (String split : app.splitSourceDirs) visit(new File(split).toPath(), app.packageName);
            }
            for (Path root : roots()) visit(root, "");
            while (true) {
                scanner.checkCancelled();
                Path folder;
                try (Cursor row = db.rawQuery("select path from dirs where done=0 limit 1", null)) {
                    if (!row.moveToFirst()) break;
                    folder = new File(row.getString(0)).toPath();
                }
                try (DirectoryStream<Path> children = Files.newDirectoryStream(folder)) {
                    for (Path child : children) visit(child, "");
                } catch (IOException | SecurityException | java.nio.file.DirectoryIteratorException error) {
                    unavailable(folder, "Cannot read directory");
                }
                db.execSQL("update dirs set done=1 where path=?", new Object[]{folder.toString()});
            }
        }
        db.execSQL("delete from files where seen=0");
        db.execSQL("update job set active=0");
        pendingBytes = 0;
        update(true);
        flush();
    }

    void interrupted() {
        pendingBytes = 0;
        update(true);
        if (transaction) flush();
    }

    @Override public void close() {
        if (transaction) db.endTransaction();
        db.close();
    }
}
