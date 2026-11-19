const encoder = new TextEncoder();

function response(result, status = 200) {
  return Response.json(result, { status, headers: { "Cache-Control": "no-store" } });
}

async function matches(candidate, expected) {
  if (candidate.length > 256 || expected.length < 32) return false;
  const digest = async value => new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
  const [actualDigest, expectedDigest] = await Promise.all([digest(candidate), digest(expected)]);
  let difference = 0;
  for (let index = 0; index < actualDigest.length; index++) {
    difference |= actualDigest[index] ^ expectedDigest[index];
  }
  return difference === 0;
}

async function readJson(request) {
  if (!request.body) throw new Error("empty request");
  const reader = request.body.getReader();
  const data = new Uint8Array(128);
  let end = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (end + value.byteLength > data.length) {
        await reader.cancel();
        throw new Error("oversized request");
      }
      data.set(value, end);
      end += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(0, end)));
}

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== "/v1/report") return response({ error: "not found" }, 404);
    if (request.method !== "POST") return response({ error: "method" }, 405);
    const auth = request.headers.get("Authorization") ?? "";
    if (!auth.startsWith("Bearer ") || !await matches(auth.slice(7), env.SHIELDBOT_REPORT_TOKEN ?? "")) {
      return response({ error: "unauthorized" }, 401);
    }
    let report;
    try {
      report = await readJson(request);
    } catch {
      return response({ error: "invalid report" }, 400);
    }
    if (!report || Object.keys(report).length !== 1 || typeof report.prefix !== "string"
        || !/^[0-9a-f]{12}$/.test(report.prefix)) {
      return response({ error: "invalid report" }, 400);
    }
    const day = new Date().toISOString().slice(0, 10);
    await env.DB.prepare(
      "INSERT INTO observations(day, prefix, reports) VALUES (?, ?, 1) " +
      "ON CONFLICT(day, prefix) DO UPDATE SET reports = reports + 1"
    ).bind(day, report.prefix).run();
    return response({ recorded: true });
  },
};
