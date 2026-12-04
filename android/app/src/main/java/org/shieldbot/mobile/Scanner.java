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
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

final class Scanner {
    static final int MALICIOUS = 80;
    static final int SUSPICIOUS = 45;
    private static final int HEAD = 256 * 1024;
    private static final Pattern PDF_NAME = Pattern.compile("/[A-Za-z0-9#]{2,40}");
    private static final Pattern PDF_ESCAPE = Pattern.compile("#([0-9A-Fa-f]{2})");
    private static final Pattern PDF_EMBEDDED_PROGRAM = Pattern.compile(
        "(?i)/(?:UF|F)\\s*\\([^)]{0,200}\\.(?:exe|scr|com|bat|cmd|js|jse|vbs|vbe|hta|ps1|msi|lnk|apk|jar|dll)\\)");
    private static final Set<String> PDF_ACTIVE = new HashSet<>(Arrays.asList("JavaScript", "JS", "Launch", "OpenAction", "AA", "EmbeddedFile"));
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
        if (backing != null) budget.expanded = Math.max(budget.expanded, backing.length() * 4);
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
                if (budget.expanded < 0) throw new BudgetExceeded();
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
        if (archiveDropped) budget.note = "Archive over " + (ARCHIVE_LIMIT >> 20) + " MiB opened through the file picker was checked as a whole but not unpacked";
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
            budget.note = "Archives are nested too deeply to open all of them";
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
                    budget.note = "Holds more than 4,096 files; the rest were not opened";
                    break;
                }
                if (entry.isDirectory()) continue;
                String member = entry.getName();
                String lower = member.toLowerCase(Locale.ROOT);
                long packed = entry.getCompressedSize();
                long unpacked = entry.getSize();
                if (packed > 0 && unpacked > 64L * 1024 * 1024 && unpacked / packed > 200) {
                    budget.note = "Contains a file that inflates over 200 times its size, skipped as a possible zip bomb";
                    verdict.reasons.add("Possible zip bomb");
                    continue;
                }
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
        } catch (BudgetExceeded error) {
            budget.note = "Too large to unpack completely; the whole file was still checked against known threats";
        } catch (IOException | IllegalArgumentException error) {
            budget.note = "Part of this archive could not be read, usually because it is password-protected or damaged";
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
        if (verdict.kind.equals("pdf")) pdf(verdict, new String(head, StandardCharsets.ISO_8859_1));
        if (verdict.kind.equals("script")) {
            String text = new String(head, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            if ((text.contains("curl ") || text.contains("wget ")) && (text.contains("| sh") || text.contains("|sh") || text.contains("| bash"))) {
                add(verdict, 45, "Downloads and runs code");
            }
            if (text.contains("pm install") || text.contains("pm grant")) add(verdict, 20, "Installs apps or grants permissions");
            if (text.contains("su -c") || text.contains("/system/xbin/su")) add(verdict, 20, "Requests root access");
        }
    }

    private static void pdf(Verdict verdict, String text) {
        Set<String> names = new HashSet<>();
        boolean hidden = false;
        Matcher matcher = PDF_NAME.matcher(text);
        while (matcher.find()) {
            String token = matcher.group().substring(1);
            if (token.indexOf('#') >= 0) {
                StringBuffer decoded = new StringBuffer();
                Matcher escape = PDF_ESCAPE.matcher(token);
                while (escape.find()) escape.appendReplacement(decoded, Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(escape.group(1), 16))));
                escape.appendTail(decoded);
                String plain = decoded.toString();
                if (!plain.equals(token) && PDF_ACTIVE.contains(plain)) hidden = true;
                token = plain;
            }
            names.add(token);
        }
        boolean script = names.contains("JavaScript") || names.contains("JS");
        if (names.contains("Launch")) add(verdict, 45, "PDF that launches programs");
        if (PDF_EMBEDDED_PROGRAM.matcher(text).find()) add(verdict, 45, "PDF carries a program inside");
        if (hidden) add(verdict, 35, "PDF hides its commands");
        if (script && (names.contains("OpenAction") || names.contains("AA"))) add(verdict, 25, "PDF runs script when opened");
        else if (script) add(verdict, 10, "PDF contains script");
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

    private static final class BudgetExceeded extends IOException {
    }

    private static final class Budget {
        long expanded = 512L * 1024 * 1024;
        int entries = 4096;
        String note;
        File backing;
    }
}
