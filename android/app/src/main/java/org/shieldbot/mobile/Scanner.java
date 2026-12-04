package org.shieldbot.mobile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

final class Scanner {
    static final int MALICIOUS = 80;
    static final int SUSPICIOUS = 45;
    private static final int HEAD = 64 * 1024;
    private static final long ARCHIVE_LIMIT = 32L * 1024 * 1024;
    private static final Set<String> DOCUMENTS = new HashSet<>(Arrays.asList(
        "jpg", "jpeg", "png", "gif", "webp", "heic", "mp4", "mkv", "mov", "3gp", "mp3", "m4a", "opus", "ogg",
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "vcf"));
    private static final Set<String> PROGRAMS = new HashSet<>(Arrays.asList(
        "apk", "apks", "xapk", "dex", "so", "exe", "scr", "com", "bat", "cmd", "js", "vbs", "hta", "lnk", "ps1", "msi", "sh", "jar"));

    static final class Verdict {
        String name;
        String sha256;
        String kind = "data";
        String signature;
        String member;
        long size;
        int score;
        final List<String> reasons = new ArrayList<>();

        int level() {
            if (signature != null || score >= MALICIOUS) return 2;
            return score >= SUSPICIOUS ? 1 : 0;
        }

        String label() {
            return level() == 2 ? "Threat" : level() == 1 ? "Suspicious" : "Clean";
        }

        String explain() {
            if (signature != null) return "Matches " + signature + " in ShieldBot's definitions";
            return reasons.isEmpty() ? "No warning signs" : String.join(" · ", reasons);
        }
    }

    interface Report {
        void finding(Verdict verdict, String path);
    }

    private final Definitions definitions;
    private final BooleanSupplier cancelled;
    private final Report report;
    long files;
    long members;
    long matches;
    long suspicious;
    long incomplete;
    long bytes;

    Scanner(Definitions definitions, BooleanSupplier cancelled, Report report) {
        this.definitions = definitions;
        this.cancelled = cancelled;
        this.report = report;
    }

    int version() {
        return definitions.version;
    }

    boolean allowed(String sha256) {
        return definitions.isAllowed(sha256);
    }

    void checkCancelled() {
        if (cancelled.getAsBoolean()) throw new CancellationException();
    }

    void gap(String path, String reason) {
        incomplete++;
        Verdict verdict = new Verdict();
        verdict.name = path;
        verdict.kind = "incomplete";
        verdict.reasons.add(reason);
        report.finding(verdict, path);
    }

    Verdict file(String path, InputStream source) throws IOException {
        return file(path, source, null);
    }

    Verdict file(File file) throws IOException {
        try (InputStream source = new FileInputStream(file)) {
            return file(file.getAbsolutePath(), source, file);
        }
    }

    private Verdict file(String path, InputStream source, File backing) throws IOException {
        files++;
        Budget budget = new Budget();
        budget.backing = backing;
        Verdict verdict = inspect(path, source, 0, budget);
        if (allowed(verdict.sha256)) {
            verdict.score = 0;
            verdict.signature = null;
            verdict.reasons.clear();
            return verdict;
        }
        if (budget.note != null) gap(path, budget.note);
        if (verdict.level() == 2) matches++;
        else if (verdict.level() == 1) suspicious++;
        if (verdict.level() > 0) report.finding(verdict, path);
        return verdict;
    }

    private Verdict inspect(String name, InputStream source, int depth, Budget budget) throws IOException {
        MessageDigest digest = sha256();
        byte[] head = new byte[HEAD];
        int headSize = 0;
        ByteArrayOutputStream archive = null;
        boolean archiveDropped = false;
        byte[] buffer = new byte[65536];
        long size = 0;
        while (true) {
            checkCancelled();
            int count = source.read(buffer);
            if (count == -1) break;
            digest.update(buffer, 0, count);
            if (headSize < HEAD) {
                int take = Math.min(count, HEAD - headSize);
                System.arraycopy(buffer, 0, head, headSize, take);
                headSize += take;
                if (size == 0 && headSize >= 4 && zipMagic(head) && !(depth == 0 && budget.backing != null)) {
                    archive = new ByteArrayOutputStream();
                }
            }
            size += count;
            if (depth > 0) {
                budget.expanded -= count;
                if (budget.expanded < 0) throw new IOException("archive expands too much");
            }
            if (archive != null) {
                if (size <= ARCHIVE_LIMIT) {
                    archive.write(buffer, 0, count);
                } else {
                    archive = null;
                    archiveDropped = true;
                }
            }
        }
        bytes += depth == 0 ? size : 0;
        Verdict verdict = new Verdict();
        verdict.name = name;
        verdict.size = size;
        verdict.sha256 = hex(digest.digest());
        byte[] top = Arrays.copyOf(head, headSize);
        verdict.kind = kind(top);
        verdict.signature = definitions.match(verdict.sha256);
        analyze(verdict, name, top);
        if (archiveDropped) budget.note = "archive larger than " + (ARCHIVE_LIMIT >> 20) + " MiB was hashed but not unpacked";
        if (archive != null) {
            byte[] data = archive.toByteArray();
            archive = null;
            unpack(verdict, name, () -> new Entries(new ZipInputStream(new ByteArrayInputStream(data))), depth, budget);
        } else if (depth == 0 && budget.backing != null && "archive".equals(verdict.kind)) {
            File backing = budget.backing;
            unpack(verdict, name, () -> new Entries(new ZipFile(backing)), depth, budget);
        }
        return verdict;
    }

    private interface Opener {
        Entries open() throws IOException;
    }

    private static final class Entries implements AutoCloseable {
        private final ZipInputStream stream;
        private final ZipFile file;
        private final Enumeration<? extends ZipEntry> list;
        private ZipEntry current;

        Entries(ZipInputStream stream) {
            this.stream = stream;
            this.file = null;
            this.list = null;
        }

        Entries(ZipFile file) {
            this.stream = null;
            this.file = file;
            this.list = file.entries();
        }

        ZipEntry next() throws IOException {
            if (stream != null) return current = stream.getNextEntry();
            return current = list.hasMoreElements() ? list.nextElement() : null;
        }

        InputStream content() throws IOException {
            return stream != null ? stream : file.getInputStream(current);
        }

        void done(InputStream content) throws IOException {
            if (stream != null) stream.closeEntry();
            else content.close();
        }

        @Override public void close() throws IOException {
            if (stream != null) stream.close();
            else file.close();
        }
    }

    private void unpack(Verdict verdict, String name, Opener opener, int depth, Budget budget) {
        if (depth >= 3) {
            budget.note = "archive nesting limit";
            return;
        }
        boolean android = false;
        boolean apkInside = false;
        boolean macro = false;
        try (Entries zip = opener.open()) {
            ZipEntry entry;
            while ((entry = zip.next()) != null) {
                checkCancelled();
                if (--budget.entries < 0) {
                    budget.note = "archive has too many entries";
                    break;
                }
                if (entry.isDirectory()) continue;
                String member = entry.getName();
                String lower = member.toLowerCase(Locale.ROOT);
                if (lower.equals("androidmanifest.xml") || lower.equals("classes.dex")) android = true;
                if (lower.endsWith(".apk")) apkInside = true;
                if (lower.endsWith("vbaproject.bin")) macro = true;
                members++;
                InputStream content = zip.content();
                Verdict inner = inspect(name + " › " + member, content, depth + 1, budget);
                if (inner.level() > verdict.level() || (inner.signature != null && verdict.signature == null)) {
                    verdict.signature = verdict.signature != null ? verdict.signature : inner.signature;
                    verdict.member = member;
                    if (inner.score > 0) {
                        verdict.score = Math.max(verdict.score, inner.score);
                        for (String reason : inner.reasons) {
                            if (!verdict.reasons.contains(reason)) verdict.reasons.add(reason);
                        }
                    }
                }
                zip.done(content);
            }
        } catch (IOException | IllegalArgumentException error) {
            budget.note = error.getMessage() == null ? "archive could not be fully read" : error.getMessage();
        }
        if (android) {
            verdict.kind = "android app";
            String ext = extension(name);
            if (DOCUMENTS.contains(ext)) add(verdict, 85, "Android app disguised as ." + ext);
        }
        if (apkInside && depth == 0) add(verdict, 15, "Android app hidden inside an archive");
        if (macro) add(verdict, 35, "Office document with macros");
    }

    private void analyze(Verdict verdict, String name, byte[] head) {
        String base = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('›')) + 1).trim();
        String lower = base.toLowerCase(Locale.ROOT);
        String ext = extension(lower);
        if (base.indexOf('\u202e') >= 0) add(verdict, 50, "Name hides its real extension");
        String[] parts = lower.split("\\.");
        if (parts.length >= 3 && PROGRAMS.contains(parts[parts.length - 1]) && DOCUMENTS.contains(parts[parts.length - 2])) {
            add(verdict, 45, "Double extension ." + parts[parts.length - 2] + "." + parts[parts.length - 1]);
        }
        boolean program = verdict.kind.equals("windows program") || verdict.kind.equals("linux program") || verdict.kind.equals("dex code");
        if (program && DOCUMENTS.contains(ext)) add(verdict, 60, "Program disguised as ." + ext);
        if (verdict.kind.equals("pdf")) {
            String text = new String(head, StandardCharsets.ISO_8859_1);
            boolean script = text.contains("/JavaScript") || text.contains("/JS");
            if (text.contains("/Launch")) add(verdict, 60, "PDF that launches programs");
            if (script && (text.contains("/OpenAction") || text.contains("/AA"))) add(verdict, 45, "PDF runs script when opened");
        }
        if (verdict.kind.equals("script")) {
            String text = new String(head, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            if ((text.contains("curl ") || text.contains("wget ")) && (text.contains("| sh") || text.contains("|sh") || text.contains("| bash"))) {
                add(verdict, 45, "Downloads and runs code");
            }
            if (text.contains("pm install") || text.contains("pm grant")) add(verdict, 20, "Installs apps or grants permissions");
            if (text.contains("su -c") || text.contains("/system/xbin/su")) add(verdict, 20, "Requests root access");
        }
    }

    private static void add(Verdict verdict, int weight, String reason) {
        if (verdict.reasons.contains(reason)) return;
        verdict.score += weight;
        verdict.reasons.add(reason);
    }

    static String kind(byte[] head) {
        if (head.length >= 4 && zipMagic(head)) return "archive";
        if (head.length >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') return "linux program";
        if (head.length >= 2 && head[0] == 'M' && head[1] == 'Z') return "windows program";
        if (head.length >= 4 && head[0] == 'd' && head[1] == 'e' && head[2] == 'x' && head[3] == '\n') return "dex code";
        if (head.length >= 5 && head[0] == '%' && head[1] == 'P' && head[2] == 'D' && head[3] == 'F') return "pdf";
        if (head.length >= 2 && head[0] == '#' && head[1] == '!') return "script";
        return "data";
    }

    private static boolean zipMagic(byte[] head) {
        return head[0] == 'P' && head[1] == 'K' && ((head[2] == 3 && head[3] == 4) || (head[2] == 5 && head[3] == 6));
    }

    static String extension(String name) {
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('›'));
        int dot = name.lastIndexOf('.');
        return dot > slash ? name.substring(dot + 1).toLowerCase(Locale.ROOT).trim() : "";
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new AssertionError(error);
        }
    }

    static String hex(byte[] hash) {
        StringBuilder hex = new StringBuilder(hash.length * 2);
        for (byte value : hash) {
            hex.append(Character.forDigit((value >>> 4) & 15, 16));
            hex.append(Character.forDigit(value & 15, 16));
        }
        return hex.toString();
    }

    private static final class Budget {
        long expanded = 256L * 1024 * 1024;
        int entries = 4096;
        String note;
        File backing;
    }
}
