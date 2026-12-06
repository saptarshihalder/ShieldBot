package org.shieldbot.mobile;

import ai.onnxruntime.NodeInfo;
import ai.onnxruntime.OnnxTensor;
import ai.onnxruntime.OrtEnvironment;
import ai.onnxruntime.OrtException;
import ai.onnxruntime.OrtSession;
import ai.onnxruntime.TensorInfo;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.FloatBuffer;
import java.nio.LongBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

final class Analyst implements AutoCloseable {
    static final String PACK = "qwen3.5-0.8b";
    private static final int HIDDEN = 1024;
    private static final Set<Integer> END = new HashSet<>(Arrays.asList(248044, 248046));
    private static final Pattern SPACE = Pattern.compile("\\s+", Pattern.UNICODE_CHARACTER_CLASS);
    private static final Map<String, String[]> ASK = new HashMap<>();

    static final String LEAD = "It is trying to";
    static final Map<String, String> ADVICE = new HashMap<>();

    static {
        ADVICE.put("message", "Do not tap its links, call its numbers or reply. If it claims to be your bank or a company, contact them through their official app or number.");
        ADVICE.put("link", "Do not enter passwords, card details or one-time codes there. Close the page and open the real site from a bookmark or the official app.");
        ADVICE.put("app", "Uninstall it unless you trust where it came from, and turn off any accessibility or administrator access you gave it.");
        ADVICE.put("file", "Leave it in quarantine unless you are sure where it came from. Restore it only if you trust the sender.");
        ASK.put("file", new String[]{"Decide whether this file is malicious.", "File", "Is it malicious?"});
        ASK.put("message", new String[]{"Decide whether this text message is a scam, phishing or fraud attempt.", "Message", "Is it a scam?"});
        ASK.put("link", new String[]{"Decide whether this web address leads to a phishing or malicious site.", "Address", "Is it malicious?"});
        ASK.put("app", new String[]{"Decide whether this Android app is malware, judging by the permissions it requests.", "Permissions", "Is it malware?"});
    }

    interface Source {
        ByteBuffer map(String name) throws IOException;

        InputStream open(String name) throws IOException;
    }

    static final class Assessment {
        double margin;
        double probability;
        int level;
    }

    private final OrtEnvironment env;
    private final OrtSession embed;
    private final OrtSession session;
    private final Tokenizer tokenizer;
    private final JSONObject heads;
    private final List<String> state = new ArrayList<>();
    private final Map<String, long[]> shapes = new HashMap<>();
    private long used;

    Analyst(Source source, JSONObject heads, int threads) throws IOException, OrtException {
        this.heads = heads;
        env = OrtEnvironment.getEnvironment();
        OrtSession.SessionOptions options = new OrtSession.SessionOptions();
        options.setIntraOpNumThreads(threads);
        options.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.ALL_OPT);
        try (InputStream stream = source.open("tokenizer.bin")) {
            tokenizer = new Tokenizer(stream);
        }
        embed = env.createSession(source.map("onnx/embed_tokens_q4.onnx"), options);
        session = env.createSession(source.map("onnx/analyst_q4.onnx"), options);
        for (Map.Entry<String, NodeInfo> input : session.getInputInfo().entrySet()) {
            if (input.getKey().startsWith("past_")) {
                state.add(input.getKey());
                shapes.put(input.getKey(), ((TensorInfo) input.getValue().getInfo()).getShape());
            }
        }
        used = System.currentTimeMillis();
    }

    long idleMillis() {
        return System.currentTimeMillis() - used;
    }

    static String frame(String text) {
        return "<|im_start|>user\n" + text + "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n";
    }

    @SuppressWarnings("unchecked")
    static String describe(String kind, Object item) {
        if (kind.equals("app")) {
            TreeSet<String> names = new TreeSet<>();
            for (String permission : (Collection<String>) item) names.add(permission.substring(permission.lastIndexOf('.') + 1));
            return names.isEmpty() ? "none" : String.join(", ", names);
        }
        String text = kind.equals("message") ? Cortex.mask(String.valueOf(item)) : String.valueOf(item);
        text = SPACE.matcher(text).replaceAll(" ").trim();
        int points = text.codePointCount(0, text.length());
        return points > 400 ? text.substring(0, text.offsetByCodePoints(0, 400)) : text;
    }

    static String prompt(String kind, Object item) {
        String[] ask = ASK.get(kind);
        return frame("You are ShieldBot, an offline security analyst. " + ask[0] + "\n\n" + ask[1] + ": " + describe(kind, item) + "\n\n" + ask[2]);
    }

    static String explainPrompt(String kind, Object item, String verdict, List<String> evidence) {
        String reasons = evidence.isEmpty() ? "the overall pattern" : String.join("; ", evidence);
        return frame("You are ShieldBot, an antivirus. Its detectors judged this " + kind + " to be " + verdict + " because of: "
            + reasons + ".\n\n" + ASK.get(kind)[1] + ": " + describe(kind, item)
            + "\n\nIn one short sentence, say what it is trying to trick the user into doing.") + LEAD;
    }

    static String finish(String text) {
        text = text.replace("**", "");
        int line = text.indexOf('\n');
        if (line >= 0) text = text.substring(0, line);
        text = text.trim();
        int stop = text.indexOf(". ");
        if (stop >= 0) text = text.substring(0, stop);
        text = text.replaceAll("[ .]+$", "");
        String[][] swaps = {{" the user's ", " your "}, {" the user ", " you "}, {" their ", " your "}, {" them ", " you "}};
        for (String[] swap : swaps) text = (" " + text + " ").replace(swap[0], swap[1]).trim();
        return text.isEmpty() ? "" : LEAD + " " + text + ".";
    }

    private static int[] tail(int[] ids, int limit) {
        return ids.length <= limit ? ids : Arrays.copyOfRange(ids, ids.length - limit, ids.length);
    }

    private Map<String, OnnxTensor> feeds(int[] ids, int start, OrtSession.Result previous) throws OrtException {
        long[] tokens = new long[ids.length];
        for (int i = 0; i < ids.length; i++) tokens[i] = ids[i];
        Map<String, OnnxTensor> feeds = new HashMap<>();
        try (OnnxTensor input = OnnxTensor.createTensor(env, LongBuffer.wrap(tokens), new long[]{1, ids.length});
             OrtSession.Result embedded = embed.run(java.util.Collections.singletonMap("input_ids", input))) {
            OnnxTensor vectors = (OnnxTensor) embedded.get(0);
            FloatBuffer copy = FloatBuffer.allocate(ids.length * HIDDEN);
            copy.put(vectors.getFloatBuffer());
            copy.rewind();
            feeds.put("inputs_embeds", OnnxTensor.createTensor(env, copy, new long[]{1, ids.length, HIDDEN}));
        }
        int total = start + ids.length;
        long[] mask = new long[total];
        Arrays.fill(mask, 1);
        feeds.put("attention_mask", OnnxTensor.createTensor(env, LongBuffer.wrap(mask), new long[]{1, total}));
        long[] positions = new long[3 * ids.length];
        for (int axis = 0; axis < 3; axis++) for (int i = 0; i < ids.length; i++) positions[axis * ids.length + i] = start + i;
        feeds.put("position_ids", OnnxTensor.createTensor(env, LongBuffer.wrap(positions), new long[]{3, 1, ids.length}));
        for (String name : state) {
            if (previous != null) {
                String present = name.replace("past_key_values", "present").replace("past_", "present_");
                feeds.put(name, (OnnxTensor) previous.get(present).orElseThrow(() -> new IllegalStateException(present)));
            } else {
                long[] shape = shapes.get(name).clone();
                shape[0] = 1;
                long size = 1;
                for (int i = 1; i < shape.length; i++) {
                    if (shape[i] < 0) shape[i] = 0;
                    size *= shape[i];
                }
                feeds.put(name, OnnxTensor.createTensor(env, FloatBuffer.allocate((int) size), shape));
            }
        }
        return feeds;
    }

    private void release(Map<String, OnnxTensor> feeds, boolean keepState) {
        for (Map.Entry<String, OnnxTensor> entry : feeds.entrySet()) {
            if (!(keepState && entry.getKey().startsWith("past_"))) entry.getValue().close();
        }
    }

    synchronized float[] features(String kind, Object item) throws OrtException {
        int[] ids = tail(tokenizer.encode(prompt(kind, item)), 512);
        Map<String, OnnxTensor> feeds = feeds(ids, 0, null);
        try (OrtSession.Result result = session.run(feeds, new LinkedHashSet<>(Arrays.asList("hidden", "middle")))) {
            FloatBuffer hidden = ((OnnxTensor) result.get("hidden").get()).getFloatBuffer();
            FloatBuffer middle = ((OnnxTensor) result.get("middle").get()).getFloatBuffer();
            float[] vector = new float[3 * HIDDEN];
            int last = (ids.length - 1) * HIDDEN;
            for (int i = 0; i < HIDDEN; i++) {
                vector[i] = hidden.get(last + i);
                vector[HIDDEN + i] = middle.get(last + i);
            }
            for (int t = 0; t < ids.length; t++) for (int i = 0; i < HIDDEN; i++) vector[2 * HIDDEN + i] += middle.get(t * HIDDEN + i);
            for (int i = 0; i < HIDDEN; i++) vector[2 * HIDDEN + i] /= ids.length;
            return vector;
        } finally {
            release(feeds, false);
            used = System.currentTimeMillis();
        }
    }

    private static float[] floats(String encoded) {
        FloatBuffer buffer = ByteBuffer.wrap(Base64.getDecoder().decode(encoded)).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer();
        float[] values = new float[buffer.remaining()];
        buffer.get(values);
        return values;
    }

    Assessment assess(String kind, Object item) throws OrtException, JSONException {
        JSONObject head = heads.optJSONObject(kind);
        if (head == null) return null;
        float[] vector = features(kind, item);
        float[] mean = floats(head.getString("mean"));
        float[] scale = floats(head.getString("scale"));
        float[] weights = floats(head.getString("weights"));
        double margin = head.getDouble("bias");
        for (int i = 0; i < vector.length; i++) margin += (vector[i] - mean[i]) / scale[i] * weights[i];
        Assessment assessment = new Assessment();
        assessment.margin = margin;
        assessment.probability = 1 / (1 + Math.exp(-Math.max(Math.min(margin, 40), -40)));
        assessment.level = margin >= head.getDouble("block") ? 2 : margin >= head.getDouble("warn") ? 1 : 0;
        return assessment;
    }

    synchronized String explain(String kind, Object item, String verdict, List<String> evidence, int limit) throws OrtException {
        int[] ids = tail(tokenizer.encode(explainPrompt(kind, item, verdict, evidence)), 640);
        Set<String> outputs = new LinkedHashSet<>();
        outputs.add("logits");
        for (String name : state) outputs.add(name.replace("past_key_values", "present").replace("past_", "present_"));
        int[] produced = new int[limit];
        int count = 0;
        Map<String, OnnxTensor> feeds = feeds(ids, 0, null);
        OrtSession.Result result = session.run(feeds, outputs);
        release(feeds, false);
        int length = ids.length;
        try {
            while (count < limit) {
                FloatBuffer logits = ((OnnxTensor) result.get("logits").get()).getFloatBuffer();
                int best = 0;
                float top = Float.NEGATIVE_INFINITY;
                for (int i = 0; i < logits.limit(); i++) {
                    float value = logits.get(i);
                    if (value > top) {
                        top = value;
                        best = i;
                    }
                }
                if (END.contains(best)) break;
                produced[count++] = best;
                String text = tokenizer.decode(produced, count);
                if (text.indexOf('\n') >= 0 || (count > 3 && text.endsWith(".") && !(text.length() > 1 && Character.isDigit(text.charAt(text.length() - 2))))) break;
                Map<String, OnnxTensor> next = feeds(new int[]{best}, length, result);
                OrtSession.Result following = session.run(next, outputs);
                release(next, true);
                result.close();
                result = following;
                length++;
            }
        } finally {
            result.close();
            used = System.currentTimeMillis();
        }
        return finish(tokenizer.decode(produced, count));
    }

    @Override
    public synchronized void close() {
        try {
            embed.close();
            session.close();
        } catch (OrtException ignored) {
        }
    }
}
