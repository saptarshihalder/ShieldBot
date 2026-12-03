package org.shieldbot.mobile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

final class Scanner {
    interface Report {
        void finding(String title, String detail);
    }

    interface Progress {
        void read(long bytes);
    }

    private static final int BLOCK = 32768;
    private final Map<String, JSONObject> hashes = new HashMap<>();
    private final List<ContentRule> patterns = new ArrayList<>();
    private final BooleanSupplier cancelled;
    private final Report report;
    Progress progress = bytes -> {};
    final int version;
    long files;
    long members;
    long matches;
    long incomplete;
    long bytesRead;
    String lastDigest = "";

    Scanner(JSONObject pack, BooleanSupplier cancelled, Report report) throws Exception {
        this.cancelled = cancelled;
        this.report = report;
        version = pack.getInt("version");
        JSONArray rules = pack.getJSONArray("rules");
        for (int index = 0; index < rules.length(); index++) {
            JSONObject rule = rules.getJSONObject(index);
            if (rule.has("sha256")) hashes.put(rule.getString("sha256"), rule);
            else patterns.add(new ContentRule(rule));
        }
    }

    private static final class ContentRule {
        final JSONObject rule;
        final String format;
        final int start, end;
        final List<byte[]> needles = new ArrayList<>();

        ContentRule(JSONObject rule) throws Exception {
            this.rule = rule;
            format = rule.getString("format");
            start = rule.getInt("start");
            end = rule.getInt("end");
            if (start < 0 || end > 65536 || end <= start) throw new IOException("Invalid rule window");
            JSONArray values = rule.getJSONArray("patterns");
            for (int i = 0; i < values.length(); i++) {
                String hex = values.getString(i);
                byte[] needle = new byte[hex.length() / 2];
                for (int j = 0; j < needle.length; j++)
                    needle[j] = (byte) Integer.parseInt(hex.substring(j * 2, j * 2 + 2), 16);
                needles.add(needle);
            }
        }

        boolean matches(String kind, byte[] prefix, int length) {
            if (!kind.equals(format)) return false;
            for (byte[] needle : needles) {
                boolean found = false;
                for (int i = start; !found && i + needle.length <= Math.min(length, end); i++) {
                    int j = 0;
                    while (j < needle.length && prefix[i + j] == needle[j]) j++;
                    found = j == needle.length;
                }
                if (!found) return false;
            }
            return true;
        }
    }

    private static final class Budget {
        long expanded = 32L << 20;
        int entries = 1024;
    }

    static final class ArchiveBudgetReached extends IOException {
        ArchiveBudgetReached(String detail) { super(detail); }
    }

    private final class Observed extends FilterInputStream {
        final byte[] prefix = new byte[65536];
        final byte[] pe = new byte[4];
        final MessageDigest hash;
        final int depth;
        final Budget budget;
        final String name;
        long count;
        long peOffset = -1;

        Observed(InputStream in, String name, Budget budget, int depth) {
            super(in);
            this.name = name;
            this.depth = depth;
            this.budget = budget;
            try { hash = MessageDigest.getInstance("SHA-256"); }
            catch (NoSuchAlgorithmException error) { throw new AssertionError(error); }
        }

        @Override public int read(byte[] data, int off, int len) throws IOException {
            checkCancelled();
            if (depth > 0) len = (int) Math.min(len, budget.expanded + 1);
            int n = super.read(data, off, len);
            if (n <= 0) return n;
            if (depth > 0) {
                if (n > budget.expanded) throw new ArchiveBudgetReached("Expansion budget at " + name);
                budget.expanded -= n;
            }
            hash.update(data, off, n);
            if (count < prefix.length)
                System.arraycopy(data, off, prefix, (int) count, (int) Math.min(n, prefix.length - count));
            if (count < 64 && count + n >= 64 && prefix[0] == 'M' && prefix[1] == 'Z') {
                peOffset = 0;
                for (int i = 0; i < 4; i++) peOffset |= (long) (prefix[60 + i] & 255) << (8 * i);
                if (peOffset < 64) System.arraycopy(prefix, (int) peOffset, pe, 0, 4);
            }
            if (peOffset >= 0) {
                long first = Math.max(count, peOffset), end = Math.min(count + n, peOffset + 4);
                if (first < end)
                    System.arraycopy(data, off + (int) (first - count), pe, (int) (first - peOffset), (int) (end - first));
            }
            count += n;
            if (depth == 0) progress.read(count);
            return n;
        }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 255;
        }
    }

    void checkCancelled() {
        if (cancelled.getAsBoolean()) throw new CancellationException();
    }

    void gap(String path, String reason) {
        incomplete++;
        report.finding("Incomplete · " + reason, path);
    }

    void file(String path, InputStream source) throws IOException {
        inspect(path, source, new Budget(), 0);
        files++;
    }

    private void inspect(String path, InputStream source, Budget budget, int depth) throws IOException {
        Observed observed = new Observed(source, path, budget, depth);
        BufferedInputStream input = new BufferedInputStream(observed, BLOCK);
        input.mark(4);
        int a = input.read(), b = input.read(), c = input.read(), d = input.read();
        input.reset();
        boolean zip = a == 'P' && b == 'K' && ((c == 3 && d == 4) || (c == 5 && d == 6));
        if (zip && depth >= 2) {
            gap(path, "ZIP nesting budget");
        } else if (zip) {
            try (ZipInputStream archive = new ZipInputStream(new FilterInputStream(input) {
                @Override public void close() {}
            })) {
                int read = 0;
                ZipEntry entry;
                while ((entry = archive.getNextEntry()) != null) {
                    checkCancelled();
                    String member = path + " › " + entry.getName();
                    if (budget.entries-- <= 0) throw new ArchiveBudgetReached("Entry budget at " + member);
                    read++;
                    if (!entry.isDirectory() || entry.getSize() != 0) {
                        inspect(member, archive, budget, depth + 1);
                        members++;
                    }
                    archive.closeEntry();
                }
                if (read == 0 && c == 3) gap(path, "Invalid ZIP entries");
            } catch (ArchiveBudgetReached error) {
                if (depth > 0) throw error;
                gap(path, error.getMessage());
            } catch (IOException | IllegalArgumentException error) {
                gap(path, "Unreadable archive contents · " + error.getMessage());
            }
        } else if (path.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            gap(path, "Unrecognized ZIP header");
        }
        byte[] buffer = new byte[BLOCK];
        while (input.read(buffer) >= 0) checkCancelled();
        String digest = hex(observed.hash.digest());
        String kind = a == 127 && b == 'E' && c == 'L' && d == 'F' ? "elf" :
            Arrays.equals(observed.pe, new byte[]{'P','E',0,0}) && observed.count >= observed.peOffset + 4 ? "pe" :
            zip && c == 3 ? "zip" : "other";
        List<String> hits = new ArrayList<>();
        JSONObject exact = hashes.get(digest);
        if (exact != null) hits.add(exact.optString("id"));
        else for (ContentRule rule : patterns)
            if (rule.matches(kind, observed.prefix, (int) Math.min(observed.count, 65536)))
                hits.add(rule.rule.optString("id"));
        if (!hits.isEmpty()) {
            matches++;
            report.finding("Signature match", path + "\n" + String.join(", ", hits) + "\n" + digest);
        }
        if (depth == 0) {
            bytesRead += observed.count;
            lastDigest = digest;
        }
    }

    private static String hex(byte[] hash) {
        StringBuilder result = new StringBuilder(64);
        for (byte value : hash) {
            result.append(Character.forDigit((value >>> 4) & 15, 16));
            result.append(Character.forDigit(value & 15, 16));
        }
        return result.toString();
    }
}
