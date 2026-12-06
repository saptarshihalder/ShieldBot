package org.shieldbot.mobile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.IDN;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class Links {
    static final int DANGEROUS = 70;
    static final int SUSPICIOUS = 40;
    private static final List<String> KEYWORDS = Arrays.asList("login", "signin", "sign-in", "verify", "verification",
        "account", "secure", "update", "confirm", "password", "wallet", "unlock", "suspended", "billing", "invoice", "kyc",
        "reward", "refund", "otp");
    private static final Map<Character, Character> LEET = new HashMap<>();
    private static final Map<Character, Character> CONFUSABLES = new HashMap<>();
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern RANDOM = Pattern.compile("(^|\\.)[a-z0-9]{25,}\\.");
    private static final Pattern MARKS = Pattern.compile("[\\u0300-\\u036f]");

    static {
        String leet = "0o1l3e4a5s7t8b@a$s";
        for (int i = 0; i < leet.length(); i += 2) LEET.put(leet.charAt(i), leet.charAt(i + 1));
        String confusable = "аaеeоoрpсcуyхxіiјjԁdѕsӏlһhԛqԝwɡgոnսuօoνvοoαaρpτtιiκkεeηnϲcӓaıiłløoßb";
        for (int i = 0; i < confusable.length(); i += 2) CONFUSABLES.put(confusable.charAt(i), confusable.charAt(i + 1));
    }

    static final class Indicator {
        final String name;
        final int weight;
        final String detail;

        Indicator(String name, int weight, String detail) {
            this.name = name;
            this.weight = weight;
            this.detail = detail;
        }

        String describe() {
            String text = name.replace('_', ' ');
            return detail == null ? text : text + " — " + detail;
        }
    }

    static final class Result {
        String url;
        String host;
        int score;
        String verdict;
        String impersonates;
        final List<Indicator> indicators = new ArrayList<>();
    }

    private final Map<String, List<String>> brands = new LinkedHashMap<>();
    private final Set<String> official = new LinkedHashSet<>();
    private final List<String> suffixes;
    private final List<String> hosting;
    private final List<String> riskyTlds;
    private final List<String> shorteners;
    private final List<String> blocked;
    private final List<String> downloads;
    private Cortex cortex;

    Links withModel(Cortex model) {
        cortex = model;
        return this;
    }

    Links(JSONObject data) throws Exception {
        JSONObject map = data.getJSONObject("brands");
        for (Iterator<String> keys = map.keys(); keys.hasNext(); ) {
            String brand = keys.next();
            List<String> domains = strings(map.getJSONArray(brand));
            brands.put(brand, domains);
            official.addAll(domains);
        }
        suffixes = strings(data.getJSONArray("suffixes"));
        hosting = strings(data.getJSONArray("hosting"));
        riskyTlds = strings(data.getJSONArray("risky_tlds"));
        shorteners = strings(data.getJSONArray("shorteners"));
        blocked = strings(data.getJSONArray("blocked"));
        downloads = strings(data.getJSONArray("dangerous_downloads"));
    }

    private static List<String> strings(JSONArray array) throws Exception {
        List<String> values = new ArrayList<>(array.length());
        for (int i = 0; i < array.length(); i++) values.add(array.getString(i));
        return values;
    }

    String registrable(String host) {
        String[] labels = trimDot(host).split("\\.", -1);
        for (int size : new int[]{3, 2}) {
            if (labels.length > size && suffixes.contains(join(labels, labels.length - size))) {
                return join(labels, labels.length - size - 1);
            }
        }
        return join(labels, Math.max(0, labels.length - 2));
    }

    private static String join(String[] labels, int from) {
        return String.join(".", Arrays.copyOfRange(labels, Math.max(0, from), labels.length));
    }

    private static String trimDot(String host) {
        return host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
    }

    static int distance(String a, String b, int limit) {
        if (Math.abs(a.length() - b.length()) > limit) return limit + 1;
        int[] previous = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) previous[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            int[] current = new int[b.length() + 1];
            current[0] = i;
            int best = i;
            for (int j = 1; j <= b.length(); j++) {
                current[j] = Math.min(Math.min(previous[j] + 1, current[j - 1] + 1),
                    previous[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1));
                best = Math.min(best, current[j]);
            }
            if (best > limit) return limit + 1;
            previous = current;
        }
        return previous[b.length()];
    }

    private static String normalize(String label) {
        StringBuilder out = new StringBuilder();
        for (char c : label.toCharArray()) out.append(LEET.getOrDefault(c, c));
        return out.toString().replace("rn", "m").replace("vv", "w").replace("-", "");
    }

    private static String skeleton(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toLowerCase(Locale.ROOT).toCharArray()) out.append(CONFUSABLES.getOrDefault(c, c));
        return MARKS.matcher(Normalizer.normalize(out, Normalizer.Form.NFKD)).replaceAll("");
    }

    private String officialFor(String domain) {
        for (Map.Entry<String, List<String>> entry : brands.entrySet()) {
            if (entry.getValue().contains(domain)) return entry.getKey();
        }
        return null;
    }

    private static Set<String> scripts(String text) {
        Set<String> found = new HashSet<>();
        text.codePoints().forEach(point -> {
            if (!Character.isLetter(point)) return;
            Character.UnicodeScript script = Character.UnicodeScript.of(point);
            if (script == Character.UnicodeScript.LATIN) found.add("LATIN");
            else if (script == Character.UnicodeScript.CYRILLIC) found.add("CYRILLIC");
            else if (script == Character.UnicodeScript.GREEK) found.add("GREEK");
            else if (script == Character.UnicodeScript.ARMENIAN) found.add("ARMENIAN");
            else found.add("OTHER");
        });
        return found;
    }

    private static Result verdict(Result result, String brand) {
        result.verdict = result.score >= DANGEROUS ? "dangerous" : result.score >= SUSPICIOUS ? "suspicious" : "safe";
        result.impersonates = result.verdict.equals("safe") ? null : brand;
        return result;
    }

    private static void add(Result result, String name, int weight, String detail) {
        result.score += weight;
        result.indicators.add(new Indicator(name, weight, detail));
    }

    boolean isOfficial(String host) {
        return official.contains(registrable(host));
    }

    Result check(String input) {
        return check(input, -1);
    }

    Result check(String input, int modelLevel) {
        Result result = new Result();
        String raw = input == null ? "" : input.trim();
        result.url = raw;
        String lowered = raw.toLowerCase(Locale.ROOT);
        if (lowered.startsWith("javascript:") || lowered.startsWith("vbscript:")) {
            add(result, "script_url", 80, null);
            return verdict(result, null);
        }
        if (lowered.startsWith("data:")) {
            add(result, "data_url", lowered.substring(0, Math.min(40, lowered.length())).contains("text/html") ? 45 : 20, null);
            return verdict(result, null);
        }
        if (!raw.contains("://")) raw = "http://" + raw;
        result.url = raw;
        String scheme;
        String rawHost;
        String rawPath;
        String query;
        boolean userInfo;
        try {
            int split = raw.indexOf("://");
            scheme = raw.substring(0, split).toLowerCase(Locale.ROOT);
            String rest = raw.substring(split + 3);
            int end = rest.length();
            for (char stop : new char[]{'/', '?', '#'}) {
                int at = rest.indexOf(stop);
                if (at >= 0) end = Math.min(end, at);
            }
            String authority = rest.substring(0, end);
            String tail = rest.substring(end);
            int hash = tail.indexOf('#');
            if (hash >= 0) tail = tail.substring(0, hash);
            int mark = tail.indexOf('?');
            rawPath = mark >= 0 ? tail.substring(0, mark) : tail;
            query = mark >= 0 ? tail.substring(mark + 1) : "";
            if (rawPath.isEmpty()) rawPath = "/";
            int at = authority.lastIndexOf('@');
            userInfo = at >= 0;
            String hostPort = at >= 0 ? authority.substring(at + 1) : authority;
            if (hostPort.startsWith("[")) {
                rawHost = hostPort.substring(0, hostPort.indexOf(']') + 1);
            } else {
                int colon = hostPort.lastIndexOf(':');
                rawHost = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
            }
            if (rawHost.contains(" ")) throw new IllegalArgumentException();
            new URI(scheme, null, "/", null);
        } catch (Exception error) {
            add(result, "malformed_url", 30, null);
            return verdict(result, null);
        }
        if (!scheme.equals("http") && !scheme.equals("https")) {
            result.score = 0;
            return verdict(result, null);
        }
        String host;
        try {
            host = rawHost.startsWith("[") ? rawHost : IDN.toASCII(rawHost, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException error) {
            host = rawHost;
        }
        host = trimDot(host).toLowerCase(Locale.ROOT);
        result.host = host;
        if (host.isEmpty()) {
            add(result, "missing_host", 30, null);
            return verdict(result, null);
        }
        String unicodeHost = host;
        if (host.contains("xn--")) {
            try {
                unicodeHost = IDN.toUnicode(host, IDN.ALLOW_UNASSIGNED);
            } catch (IllegalArgumentException ignored) {
                unicodeHost = host;
            }
        }
        String domain = registrable(host);
        String path = rawPath + "?" + query;
        try {
            path = URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8.name()).toLowerCase(Locale.ROOT);
        } catch (Exception error) {
            path = path.toLowerCase(Locale.ROOT);
        }
        for (String entry : blocked) {
            if (entry.contains("/")) {
                if ((host + rawPath).toLowerCase(Locale.ROOT).startsWith(entry)) add(result, "blocklisted", 100, entry);
            } else if (host.equals(entry) || host.endsWith("." + entry)) {
                add(result, "blocklisted", 100, entry);
            }
        }
        boolean trusted = official.contains(domain);
        for (String name : official) {
            if (trusted) break;
            trusted = host.equals(name) || host.endsWith("." + name);
        }
        if (trusted) return verdict(result, officialFor(domain));
        if (IPV4.matcher(host).matches() || host.startsWith("[")) add(result, "ip_address_host", 30, null);
        if (userInfo) add(result, "credentials_in_url", 40, null);
        if (!unicodeHost.equals(host)) {
            Set<String> found = scripts(unicodeHost);
            boolean foreign = false;
            for (String script : found) foreign |= !script.equals("LATIN");
            if (found.size() > 1 || foreign) add(result, "mixed_script_hostname", 45, unicodeHost);
            String shape = skeleton(unicodeHost);
            boolean homograph = official.contains(registrable(shape));
            for (String brand : brands.keySet()) homograph |= brand.length() >= 5 && shape.contains(brand);
            if (homograph) add(result, "homograph_of_brand", 60, registrable(shape));
        }
        String[] labels = host.split("\\.", -1);
        Set<String> tokens = new HashSet<>(Arrays.asList(host.split("[.\\-_]", -1)));
        tokens.addAll(Arrays.asList(path.split("[/\\-_.?=&]", -1)));
        String baseLabel = domain.split("\\.", -1)[0];
        String seenBrand = null;
        boolean keyword = false;
        for (String word : KEYWORDS) keyword |= path.contains(word);
        for (String brand : brands.keySet()) {
            boolean inHost = false;
            if (brand.length() <= 4) inHost = tokens.contains(brand);
            else for (String label : labels) inHost |= label.contains(brand);
            if (inHost) {
                seenBrand = brand;
                boolean sub = !domain.contains(brand);
                add(result, sub ? "brand_in_subdomain" : "brand_in_domain", sub ? 50 : 45, brand);
                break;
            }
            if (brand.length() >= 5 && path.contains(brand) && keyword) {
                seenBrand = brand;
                add(result, "brand_in_path", 25, brand);
                break;
            }
        }
        if (seenBrand == null && baseLabel.length() >= 4) {
            String normalized = normalize(baseLabel);
            for (String target : official) {
                String label = target.split("\\.", -1)[0];
                if (label.length() < 4 || label.equals(baseLabel)) continue;
                int limit = label.length() < 8 ? 1 : 2;
                if (normalized.equals(label) || distance(normalized, label, limit) <= limit) {
                    add(result, "lookalike_domain", 55, target);
                    seenBrand = officialFor(target);
                    break;
                }
            }
        }
        if (seenBrand == null) {
            for (String brand : brands.keySet()) {
                boolean hidden = false;
                for (String label : labels) hidden |= brand.length() >= 5 && normalize(label).contains(brand);
                if (hidden) {
                    add(result, "disguised_brand", 55, brand);
                    seenBrand = brand;
                    break;
                }
            }
        }
        boolean credential = false;
        for (String word : KEYWORDS) credential |= path.contains(word) || host.contains(word);
        if (credential) add(result, "credential_keywords", seenBrand != null ? 10 : 5, null);
        if (scheme.equals("http") && seenBrand != null) add(result, "unencrypted_brand_page", 15, null);
        String tld = labels[labels.length - 1];
        if (riskyTlds.contains(tld)) add(result, "risky_tld", 10, tld);
        boolean free = false;
        for (String name : hosting) free |= host.equals(name) || host.endsWith("." + name);
        if (free) add(result, "free_hosting", seenBrand != null ? 15 : 5, null);
        if (shorteners.contains(domain)) add(result, "url_shortener", 10, null);
        if (labels.length >= 5) add(result, "deep_subdomains", 10, String.valueOf(labels.length));
        if (unicodeHost.length() - unicodeHost.replace("-", "").length() >= 3) add(result, "many_hyphens", 10, null);
        if (host.length() > 60) add(result, "long_hostname", 10, null);
        if (RANDOM.matcher(host).find()) add(result, "random_looking_label", 10, null);
        Cortex.Verdict judged = cortex == null ? null : cortex.host(host);
        int level = modelLevel >= 0 ? modelLevel : judged == null ? 0 : judged.level;
        if (level > 0) {
            String evidence = judged == null ? "" : String.join(", ", Cortex.readable(judged.evidence));
            add(result, level == 2 ? "model_phishing_host" : "model_unusual_host", level == 2 ? 30 : 10, evidence.isEmpty() ? null : evidence);
        }
        String download = path.split("\\?", -1)[0];
        for (String ext : downloads) {
            if (download.endsWith(ext)) {
                add(result, "executable_download", result.score > 0 ? 20 : 5, null);
                break;
            }
        }
        return verdict(result, seenBrand);
    }
}
