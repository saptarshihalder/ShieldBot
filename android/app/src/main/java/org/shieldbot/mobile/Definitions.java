package org.shieldbot.mobile;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

final class Definitions {
    private static Definitions loaded;
    final int version;
    final int rules;
    private final Map<String, String> hashes = new HashMap<>();
    private final SharedPreferences allowed;

    private Definitions(Context context, JSONObject pack) throws Exception {
        version = pack.getInt("version");
        Set<String> revoked = new HashSet<>();
        JSONArray withdrawn = pack.optJSONArray("revoked");
        for (int index = 0; withdrawn != null && index < withdrawn.length(); index++) revoked.add(withdrawn.getString(index));
        JSONArray list = pack.getJSONArray("rules");
        for (int index = 0; index < list.length(); index++) {
            JSONObject rule = list.getJSONObject(index);
            if (rule.has("sha256") && !revoked.contains(rule.getString("id"))) {
                hashes.put(rule.getString("sha256").toLowerCase(), rule.getString("id"));
            }
        }
        rules = hashes.size();
        allowed = context.getSharedPreferences("allowed", Context.MODE_PRIVATE);
    }

    static synchronized Definitions get(Context context) throws Exception {
        if (loaded == null) loaded = new Definitions(context.getApplicationContext(), new JSONObject(asset(context, "baseline.json")));
        return loaded;
    }

    static String asset(Context context, String name) throws IOException {
        try (InputStream stream = context.getAssets().open(name)) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            int count;
            while ((count = stream.read(buffer)) != -1) bytes.write(buffer, 0, count);
            return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    String match(String sha256) {
        if (sha256 == null || allowed.contains(sha256)) return null;
        return hashes.get(sha256);
    }

    boolean isAllowed(String sha256) {
        return sha256 != null && allowed.contains(sha256);
    }

    void allow(String sha256, String note) {
        allowed.edit().putString(sha256, note).apply();
    }

    void revoke(String sha256) {
        allowed.edit().remove(sha256).apply();
    }

    Map<String, ?> allowedFiles() {
        return allowed.getAll();
    }
}
