package org.shieldbot.mobile;

import android.content.Context;
import android.content.res.AssetFileDescriptor;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class Brain {
    static final String[] LEVELS = {"safe", "suspicious", "dangerous"};
    private static final String ROOT = "models/" + Analyst.PACK + "/";
    private static final Pattern LINKS = Pattern.compile("(?:https?://|www\\.)[^\\s<>\"']+|\\b(?:[a-z0-9-]+\\.)+(?:com|net|org|info|in|io|co|xyz|top|site|online|link|click|vip|shop|app|live|me|cc|ly)(?:/[^\\s<>\"']*)?",
        Pattern.CASE_INSENSITIVE);
    private static final Pattern SINGLE_LINK = Pattern.compile("^(?:https?://)?[^\\s/@]+\\.[a-z]{2,}(?::\\d+)?(?:[/?#]\\S*)?$", Pattern.CASE_INSENSITIVE);
    private static Cortex cortex;
    private static Links links;
    private static Analyst analyst;
    private static JSONObject heads;
    private static volatile Boolean packaged;
    private static volatile boolean failed;

    static final class Judgement {
        String kind;
        int level;
        double probability = -1;
        boolean deep;
        String title;
        String explanation;
        String advice;
        Links.Result link;
        final List<String> reasons = new ArrayList<>();
    }

    private Brain() {
    }

    static synchronized Cortex cortex(Context context) throws Exception {
        if (cortex == null) cortex = new Cortex(new JSONObject(Definitions.asset(context, "cortex.json")));
        return cortex;
    }

    static synchronized Links links(Context context) throws Exception {
        if (links == null) links = new Links(new JSONObject(Definitions.asset(context, "brands.json"))).withModel(cortex(context));
        return links;
    }

    static boolean bundled(Context context) {
        if (packaged == null) {
            try (InputStream ignored = context.getAssets().open(ROOT + "manifest.json")) {
                packaged = true;
            } catch (IOException error) {
                packaged = false;
            }
        }
        return packaged;
    }

    static boolean installed(Context context) {
        return !failed && (bundled(context) || ModelStore.present(context));
    }

    static synchronized Analyst analyst(Context context) {
        if (analyst != null) return analyst;
        if (failed) return null;
        Context app = context.getApplicationContext();
        Analyst.Source source = bundled(app) ? assets(app) : ModelStore.present(app) ? files(ModelStore.root(app)) : null;
        if (source == null) return null;
        try {
            heads = new JSONObject(Definitions.asset(app, "analyst.json")).getJSONObject("heads");
            analyst = new Analyst(source, heads, Math.max(1, Math.min(4, Runtime.getRuntime().availableProcessors() - 1)));
        } catch (Throwable error) {
            analyst = null;
            failed = true;
        }
        return analyst;
    }

    private static Analyst.Source assets(Context app) {
        return new Analyst.Source() {
            @Override
            public ByteBuffer map(String name) throws IOException {
                try (AssetFileDescriptor descriptor = app.getAssets().openFd(ROOT + name);
                     FileInputStream stream = new FileInputStream(descriptor.getFileDescriptor());
                     FileChannel channel = stream.getChannel()) {
                    return channel.map(FileChannel.MapMode.READ_ONLY, descriptor.getStartOffset(), descriptor.getLength());
                }
            }

            @Override
            public InputStream open(String name) throws IOException {
                return app.getAssets().open(ROOT + name);
            }
        };
    }

    private static Analyst.Source files(File root) {
        return new Analyst.Source() {
            @Override
            public ByteBuffer map(String name) throws IOException {
                try (RandomAccessFile file = new RandomAccessFile(new File(root, name), "r");
                     FileChannel channel = file.getChannel()) {
                    return channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size());
                }
            }

            @Override
            public InputStream open(String name) throws IOException {
                return new FileInputStream(new File(root, name));
            }
        };
    }

    static synchronized void reset() {
        if (analyst != null) analyst.close();
        analyst = null;
        failed = false;
    }

    static synchronized void release(long idleMillis) {
        if (analyst != null && analyst.idleMillis() > idleMillis) {
            analyst.close();
            analyst = null;
        }
    }

    static boolean looksLikeLink(String text) {
        return SINGLE_LINK.matcher(text.trim()).matches();
    }

    private static int fuse(String kind, Cortex.Verdict reflex, Analyst.Assessment deep, Judgement judgement) {
        if (reflex == null) return 0;
        judgement.probability = reflex.probability;
        JSONObject plan = heads == null || deep == null ? null : heads.optJSONObject(kind) == null ? null : heads.optJSONObject(kind).optJSONObject("fusion");
        if (plan == null) return reflex.level;
        Cortex.Head head = cortex.head(kind.equals("link") ? "host" : kind);
        double margin = plan.optDouble("bias") + plan.optDouble("reflex") * reflex.raw * head.scale + plan.optDouble("analyst") * deep.margin;
        judgement.probability = 1 / (1 + Math.exp(-Math.max(Math.min(margin, 40), -40)));
        judgement.deep = true;
        return margin >= plan.optDouble("block") ? 2 : margin >= plan.optDouble("warn") ? 1 : 0;
    }

    static synchronized Judgement app(Context context, List<String> requested) throws Exception {
        Judgement judgement = new Judgement();
        judgement.kind = "app";
        Cortex fast = cortex(context);
        Cortex.Verdict reflex = fast.app(requested);
        if (reflex == null) return judgement;
        Analyst.Assessment assessment = null;
        Analyst model = analyst(context);
        if (model != null) {
            List<String> known = new ArrayList<>(requested);
            known.retainAll(fast.head("app").vocabulary);
            try {
                assessment = model.assess("app", known);
            } catch (ai.onnxruntime.OrtException | org.json.JSONException | RuntimeException | LinkageError unavailable) {
                assessment = null;
            }
        }
        judgement.level = fuse("app", reflex, assessment, judgement);
        judgement.reasons.addAll(Cortex.readable(reflex.evidence));
        return judgement;
    }

    static Judgement message(Context context, String text, boolean deep, boolean explain) throws Exception {
        Judgement judgement = new Judgement();
        judgement.kind = "message";
        Cortex.Verdict reflex = cortex(context).message(text);
        Analyst model = deep ? analyst(context) : null;
        Analyst.Assessment assessment = model == null ? null : model.assess("message", text);
        int level = fuse("message", reflex, assessment, judgement);
        if (level > 0 && reflex != null) judgement.reasons.addAll(Cortex.reasons(reflex.evidence));
        Matcher matcher = LINKS.matcher(text);
        int found = 0;
        while (matcher.find() && found++ < 5) {
            String url = matcher.group().replaceAll("[.,;:!?)]+$", "");
            Links.Result result = links(context).check(url);
            int linkLevel = result.verdict.equals("dangerous") ? 2 : result.verdict.equals("suspicious") ? 1 : 0;
            if (linkLevel > 0) {
                judgement.reasons.add("link to " + (result.host == null ? result.url : result.host)
                    + (result.impersonates == null ? "" : " imitating " + result.impersonates));
            }
            level = Math.max(level, linkLevel);
        }
        judgement.level = level;
        if (model != null && explain && level > 0) {
            judgement.explanation = model.explain("message", text, LEVELS[level], judgement.reasons.subList(0, Math.min(4, judgement.reasons.size())), 48);
            judgement.advice = Analyst.ADVICE.get("message");
        }
        return judgement;
    }

    static Judgement link(Context context, String url, boolean deep, boolean explain) throws Exception {
        Judgement judgement = new Judgement();
        judgement.kind = "link";
        Links checker = links(context);
        Links.Result result = checker.check(url);
        judgement.link = result;
        judgement.level = result.verdict.equals("dangerous") ? 2 : result.verdict.equals("suspicious") ? 1 : 0;
        boolean official = result.host != null && checker.isOfficial(result.host);
        Analyst model = deep && result.host != null && !official ? analyst(context) : null;
        if (model != null) {
            Cortex.Verdict reflex = cortex.host(result.host);
            Analyst.Assessment assessment = model.assess("link", result.host);
            int level = fuse("link", reflex, assessment, judgement);
            Links.Result fused = checker.check(url, level);
            judgement.link = fused;
            judgement.level = fused.verdict.equals("dangerous") ? 2 : fused.verdict.equals("suspicious") ? 1 : 0;
            if (explain && judgement.level > 0) {
                List<String> reasons = new ArrayList<>();
                for (Links.Indicator indicator : fused.indicators) if (reasons.size() < 4) reasons.add(indicator.describe());
                judgement.explanation = model.explain("link", result.host, LEVELS[judgement.level], reasons, 48);
                judgement.advice = Analyst.ADVICE.get("link");
            }
        }
        for (Links.Indicator indicator : judgement.link.indicators) judgement.reasons.add(indicator.describe());
        judgement.title = (result.host == null ? result.url : result.host)
            + (judgement.link.impersonates == null ? "" : " · IMITATES " + judgement.link.impersonates.toUpperCase(Locale.ROOT));
        return judgement;
    }
}
