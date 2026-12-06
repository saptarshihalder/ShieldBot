package org.shieldbot.mobile;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class Tokenizer {
    private final byte[][] pieces;
    private final int[] byteToken = new int[256];
    private final HashMap<Long, Integer> mergeRank = new HashMap<>();
    private final int[] mergeResult;
    private final String[] specials;
    private final int[] specialIds;
    private final Pattern split;
    private final Map<String, int[]> cache = new HashMap<>();

    Tokenizer(InputStream input) throws IOException {
        DataInputStream in = new DataInputStream(new java.io.BufferedInputStream(input, 1 << 16));
        byte[] magic = new byte[4];
        in.readFully(magic);
        if (!"SBTK".equals(new String(magic, StandardCharsets.US_ASCII)) || in.readInt() != 1) throw new IOException("Unknown tokenizer format");
        int size = in.readInt();
        pieces = new byte[size][];
        Arrays.fill(byteToken, -1);
        for (int i = 0; i < size; i++) {
            byte[] piece = new byte[in.readUnsignedShort()];
            in.readFully(piece);
            pieces[i] = piece;
        }
        int merges = in.readInt();
        mergeResult = new int[merges];
        for (int i = 0; i < merges; i++) {
            int left = in.readInt();
            int right = in.readInt();
            mergeResult[i] = in.readInt();
            mergeRank.put(key(left, right), i);
        }
        int count = in.readInt();
        specials = new String[count];
        specialIds = new int[count];
        for (int i = 0; i < count; i++) {
            specialIds[i] = in.readInt();
            specials[i] = new String(pieces[specialIds[i]], StandardCharsets.UTF_8);
        }
        byte[] pattern = new byte[in.readUnsignedShort()];
        in.readFully(pattern);
        split = Pattern.compile(new String(pattern, StandardCharsets.UTF_8), Pattern.UNICODE_CHARACTER_CLASS | Pattern.UNICODE_CASE);
        for (int i = 0; i < 256 && i < size; i++) {
            if (pieces[i].length == 1) byteToken[pieces[i][0] & 0xFF] = i;
        }
        for (int i = 0; i < size; i++) {
            if (pieces[i].length == 1 && byteToken[pieces[i][0] & 0xFF] < 0) byteToken[pieces[i][0] & 0xFF] = i;
        }
    }

    private static long key(int left, int right) {
        return ((long) left << 32) | (right & 0xFFFFFFFFL);
    }

    int[] encode(String text) {
        List<Integer> out = new ArrayList<>();
        int start = 0;
        while (start < text.length()) {
            int best = -1;
            int at = text.length();
            for (int i = 0; i < specials.length; i++) {
                int found = text.indexOf(specials[i], start);
                if (found >= 0 && (found < at || (found == at && best >= 0 && specials[i].length() > specials[best].length()))) {
                    at = found;
                    best = i;
                }
            }
            if (at > start) ordinary(text.substring(start, at), out);
            if (best < 0) break;
            out.add(specialIds[best]);
            start = at + specials[best].length();
        }
        int[] ids = new int[out.size()];
        for (int i = 0; i < ids.length; i++) ids[i] = out.get(i);
        return ids;
    }

    private void ordinary(String text, List<Integer> out) {
        String normal = Normalizer.normalize(text, Normalizer.Form.NFC);
        Matcher matcher = split.matcher(normal);
        int last = 0;
        while (matcher.find()) {
            if (matcher.start() > last) word(normal.substring(last, matcher.start()), out);
            if (matcher.end() > matcher.start()) word(matcher.group(), out);
            last = matcher.end();
        }
        if (last < normal.length()) word(normal.substring(last), out);
    }

    private void word(String word, List<Integer> out) {
        int[] known = cache.get(word);
        if (known == null) {
            known = bpe(word.getBytes(StandardCharsets.UTF_8));
            if (cache.size() > 20000) cache.clear();
            cache.put(word, known);
        }
        for (int id : known) out.add(id);
    }

    private int[] bpe(byte[] bytes) {
        int[] parts = new int[bytes.length];
        for (int i = 0; i < bytes.length; i++) parts[i] = byteToken[bytes[i] & 0xFF];
        int length = parts.length;
        while (length > 1) {
            int bestRank = Integer.MAX_VALUE;
            int bestAt = -1;
            for (int i = 0; i + 1 < length; i++) {
                Integer rank = mergeRank.get(key(parts[i], parts[i + 1]));
                if (rank != null && rank < bestRank) {
                    bestRank = rank;
                    bestAt = i;
                }
            }
            if (bestAt < 0) break;
            int left = parts[bestAt];
            int right = parts[bestAt + 1];
            int merged = mergeResult[bestRank];
            int write = 0;
            for (int read = 0; read < length; read++) {
                if (read + 1 < length && parts[read] == left && parts[read + 1] == right) {
                    parts[write++] = merged;
                    read++;
                } else {
                    parts[write++] = parts[read];
                }
            }
            length = write;
        }
        return Arrays.copyOf(parts, length);
    }

    String decode(int[] ids, int count) {
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < count; i++) {
            if (ids[i] >= 0 && ids[i] < pieces.length) bytes.write(pieces[ids[i]], 0, pieces[ids[i]].length);
        }
        return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
    }
}
