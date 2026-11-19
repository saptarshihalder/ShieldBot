import assert from "node:assert/strict";
import test from "node:test";
import worker from "./worker.mjs";

test("only an authorized digest prefix reaches D1", async () => {
  const writes = [];
  const token = "x".repeat(40);
  const env = {
    SHIELDBOT_REPORT_TOKEN: token,
    DB: {
      prepare(sql) {
        assert.ok(sql.includes("ON CONFLICT"));
        return { bind: (...values) => ({ run: async () => writes.push(values) }) };
      }
    }
  };
  const make = (body, authorization = `Bearer ${token}`) => new Request("https://example.test/v1/report", {
    method: "POST",
    body: JSON.stringify(body),
    headers: { Authorization: authorization },
  });
  assert.equal((await worker.fetch(make({ prefix: "a".repeat(64) }), env)).status, 400);
  assert.equal((await worker.fetch(make({ prefix: "b".repeat(12), hostname: "local" }), env)).status, 400);
  assert.equal((await worker.fetch(make({ prefix: "c".repeat(12) }, "Bearer wrong"), env)).status, 401);
  assert.equal((await worker.fetch(make({ prefix: "d".repeat(12) }), env)).status, 200);
  assert.equal(writes.length, 1);
  assert.match(writes[0][0], /^\d{4}-\d{2}-\d{2}$/);
  assert.equal(writes[0][1], "d".repeat(12));
});
