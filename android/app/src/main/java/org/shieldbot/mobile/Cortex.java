package org.shieldbot.mobile;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class Cortex {
    static final int UNICODE = unicodeClasses();
    private static final int FLAGS = UNICODE;
    private static final Pattern EMAIL = Pattern.compile("[\\w.+-]+@[\\w-]+\\.[\\w.-]+", FLAGS);
    private static final Pattern URL = Pattern.compile("(?:https?://|www\\.)([^\\s/?#<>]+)[^\\s<>]*", FLAGS | Pattern.CASE_INSENSITIVE);
    private static final Pattern PHONE_MASK = Pattern.compile("(?<![\\w<])\\+?\\d(?:[ \\-()]?\\d){7,14}(?![\\w>])", FLAGS);
    private static final Pattern NUMBER = Pattern.compile("(?<![\\w<])\\d{5,}(?![\\w>])", FLAGS);
    private static final Pattern WORD = Pattern.compile("<[a-z_]+>|[a-z0-9£$€₹]+(?:'[a-z]+)?", FLAGS);
    private static final Pattern LINK = Pattern.compile("<url>|https?://|www\\.|\\b[a-z0-9-]+\\.(?:com|net|org|info|ly|co|in|io|xyz|top|me|link|online|site|click|vip|shop|cc|app)\\b", FLAGS);
    private static final Pattern MONEY = Pattern.compile("[£$€₹]|\\b(?:rs|inr|usd|cash|prize|reward|won|winner|claim|refund|bonus)\\b", FLAGS);
    private static final Pattern PIECES = Pattern.compile("[.\\-_]");
    private static final Set<String> READABLE = new HashSet<>(Arrays.asList("w", "sub", "parent", "tld", "b", "p", "pp", "has"));

    static final class Verdict {
        int raw;
        int level;
        double probability;
        final List<String> evidence = new ArrayList<>();
    }

    static final class Head {
        final String name;
        final int dim;
        final int bias;
        final double scale;
        final int warn;
        final int block;
        final byte[] weights;
        final Set<String> vocabulary = new HashSet<>();
        final String detected;

        Head(JSONObject spec) throws JSONException {
            name = spec.getString("name");
            dim = spec.getInt("dim");
            bias = spec.getInt("bias");
            scale = spec.getDouble("scale");
            warn = spec.getInt("warn");
            block = spec.getInt("block");
            weights = Base64.getDecoder().decode(spec.getString("weights"));
            JSONArray words = spec.optJSONArray("vocabulary");
            if (words != null) for (int i = 0; i < words.length(); i++) vocabulary.add(words.getString(i));
            JSONObject metrics = spec.optJSONObject("metrics");
            JSONObject warnMetrics = metrics == null ? null : metrics.optJSONObject("warn");
            detected = warnMetrics == null ? "" : String.format(Locale.ROOT, "%.0f%%", warnMetrics.optDouble("detected") * 100);
            if (weights.length != dim) throw new JSONException("Model weights do not match the declared size");
        }

        Verdict evaluate(Set<String> tokens) {
            Map<Integer, String> seen = new HashMap<>();
            for (String token : tokens) {
                int index = (int) (Integer.toUnsignedLong(fnv(token)) % dim);
                String held = seen.get(index);
                if (held == null || token.compareTo(held) < 0) seen.put(index, token);
            }
            Verdict verdict = new Verdict();
            verdict.raw = bias;
            List<Object[]> parts = new ArrayList<>();
            for (Map.Entry<Integer, String> entry : seen.entrySet()) {
                int value = weights[entry.getKey()];
                verdict.raw += value;
                if (value > 0) parts.add(new Object[]{value, entry.getValue()});
            }
            parts.sort((a, b) -> {
                int byValue = Integer.compare((Integer) b[0], (Integer) a[0]);
                return byValue != 0 ? byValue : ((String) a[1]).compareTo((String) b[1]);
            });
            for (Object[] part : parts) {
                String token = (String) part[1];
                if (READABLE.contains(token.substring(0, token.indexOf(':'))) && verdict.evidence.size() < 6) verdict.evidence.add(token);
            }
            verdict.level = verdict.raw >= block ? 2 : verdict.raw >= warn ? 1 : 0;
            double margin = Math.max(Math.min(verdict.raw * scale, 40), -40);
            verdict.probability = 1 / (1 + Math.exp(-margin));
            return verdict;
        }
    }

    private final Map<String, Head> heads = new HashMap<>();

    Cortex(JSONObject spec) throws JSONException {
        JSONArray list = spec.getJSONArray("heads");
        for (int i = 0; i < list.length(); i++) {
            Head head = new Head(list.getJSONObject(i));
            heads.put(head.name, head);
        }
    }

    Head head(String name) {
        return heads.get(name);
    }

    Verdict host(String host) {
        Head head = heads.get("host");
        return head == null ? null : head.evaluate(hostTokens(host));
    }

    Verdict message(String text) {
        Head head = heads.get("message");
        return head == null ? null : head.evaluate(messageTokens(text));
    }

    Verdict app(Collection<String> permissions) {
        Head head = heads.get("app");
        return head == null ? null : head.evaluate(appTokens(permissions, head.vocabulary));
    }

    private static int unicodeClasses() {
        try {
            Pattern.compile("\\w", Pattern.UNICODE_CHARACTER_CLASS);
            return Pattern.UNICODE_CHARACTER_CLASS;
        } catch (IllegalArgumentException unsupported) {
            return 0;
        }
    }

    static int fnv(String text) {
        int value = 0x811C9DC5;
        for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
            value ^= (b & 0xFF);
            value *= 0x01000193;
        }
        return value;
    }

    private static String bucket(int value, int step, int cap) {
        return String.valueOf(Math.min(value / step, cap));
    }

    static String mask(String text) {
        text = EMAIL.matcher(text).replaceAll("<EMAIL_ADDRESS>");
        Matcher link = URL.matcher(text);
        StringBuilder out = new StringBuilder();
        int last = 0;
        while (link.find()) {
            out.append(text, last, link.start());
            String host = link.group(1).toLowerCase(Locale.ROOT);
            out.append(host.startsWith("www.") ? host.substring(4) : host);
            last = link.end();
        }
        out.append(text.substring(last));
        text = PHONE_MASK.matcher(out.toString()).replaceAll("<PHONE_NUMBER>");
        return NUMBER.matcher(text).replaceAll("<NUMBER>");
    }

    static Set<String> hostTokens(String host) {
        host = host.toLowerCase(Locale.ROOT).replaceAll("^\\.+|\\.+$", "");
        if (host.startsWith("www.")) host = host.substring(4);
        String[] labels = host.split("\\.", -1);
        Set<String> tokens = new LinkedHashSet<>();
        int digits = 0;
        int hyphens = 0;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (Character.isDigit(c)) digits++;
            if (c == '-') hyphens++;
        }
        tokens.add("len:" + bucket(host.codePointCount(0, host.length()), 6, 12));
        tokens.add("labels:" + Math.min(labels.length, 7));
        tokens.add("digits:" + bucket(digits, 2, 6));
        tokens.add("hyphens:" + Math.min(hyphens, 5));
        tokens.add("tld:" + labels[labels.length - 1]);
        String framed = "^" + host + "$";
        for (int size = 3; size <= 5; size++) {
            for (int start = 0; start + size <= framed.length(); start++) tokens.add("c:" + framed.substring(start, start + size));
        }
        for (String piece : PIECES.split(host, -1)) if (!piece.isEmpty()) tokens.add("w:" + piece);
        if (labels.length > 2) {
            tokens.add("sub:" + labels[0]);
            tokens.add("parent:" + labels[labels.length - 2] + "." + labels[labels.length - 1]);
        }
        return tokens;
    }

    static Set<String> messageTokens(String text) {
        text = mask(text);
        String lowered = text.toLowerCase(Locale.ROOT);
        List<String> words = new ArrayList<>();
        Matcher matcher = WORD.matcher(lowered);
        while (matcher.find()) {
            String word = matcher.group();
            boolean number = !word.isEmpty();
            for (int i = 0; i < word.length() && number; i++) number = word.charAt(i) >= '0' && word.charAt(i) <= '9';
            words.add(number ? "<n" + Math.min(word.length(), 8) + ">" : word);
        }
        Set<String> tokens = new LinkedHashSet<>();
        for (String word : words) tokens.add("w:" + word);
        for (int i = 0; i + 1 < words.size(); i++) tokens.add("b:" + words.get(i) + " " + words.get(i + 1));
        int letters = 0;
        int upper = 0;
        for (int i = 0; i < text.length(); ) {
            int point = text.codePointAt(i);
            if (Character.isLetter(point)) {
                letters++;
                if (Character.isUpperCase(point)) upper++;
            }
            i += Character.charCount(point);
        }
        tokens.add("caps:" + (letters == 0 ? 0 : Math.min(10 * upper / letters, 9)));
        tokens.add("size:" + bucket(text.codePointCount(0, text.length()), 40, 6));
        if (LINK.matcher(lowered).find()) tokens.add("has:link");
        if (lowered.contains("<phone_number>")) tokens.add("has:phone");
        if (MONEY.matcher(lowered).find()) tokens.add("has:money");
        if (text.indexOf('!') >= 0) tokens.add("has:bang");
        return tokens;
    }

    static Set<String> appTokens(Collection<String> permissions, Set<String> vocabulary) {
        TreeSet<String> present = new TreeSet<>();
        for (String permission : permissions) if (vocabulary.contains(permission)) present.add(permission);
        List<String> ordered = new ArrayList<>(present);
        Set<String> tokens = new LinkedHashSet<>();
        for (String permission : ordered) tokens.add("p:" + permission);
        tokens.add("count:" + bucket(ordered.size(), 4, 8));
        for (int i = 0; i < ordered.size(); i++) {
            for (int j = i + 1; j < ordered.size(); j++) tokens.add("pp:" + ordered.get(i) + "|" + ordered.get(j));
        }
        return tokens;
    }

    static List<String> readable(List<String> evidence) {
        List<String> shown = new ArrayList<>();
        for (String token : evidence) {
            int colon = token.indexOf(':');
            String kind = token.substring(0, colon);
            String value = token.substring(colon + 1);
            switch (kind) {
                case "p": value = value.substring(value.lastIndexOf('.') + 1); break;
                case "pp": {
                    String[] pair = value.split("\\|");
                    value = pair[0].substring(pair[0].lastIndexOf('.') + 1) + " + " + pair[1].substring(pair[1].lastIndexOf('.') + 1);
                    break;
                }
                case "tld": value = "." + value; break;
                case "has":
                    if (value.equals("link")) value = "contains a link";
                    else if (value.equals("phone")) value = "contains a phone number";
                    else if (value.equals("money")) value = "mentions money or prizes";
                    else if (value.equals("bang")) value = "uses exclamation marks";
                    break;
                default: break;
            }
            if (!shown.contains(value)) shown.add(value);
            if (shown.size() == 4) break;
        }
        return shown;
    }

    static List<String> reasons(List<String> evidence) {
        List<String> flags = new ArrayList<>();
        List<String> words = new ArrayList<>();
        for (String token : evidence) {
            String value = readable(java.util.Collections.singletonList(token)).get(0);
            if (token.startsWith("has:")) flags.add(value);
            else if (!value.startsWith("<") && !words.contains("\"" + value + "\"")) words.add("\"" + value + "\"");
        }
        if (!words.isEmpty()) flags.add("wording such as " + String.join(", ", words.subList(0, Math.min(3, words.size()))));
        return flags;
    }
}
