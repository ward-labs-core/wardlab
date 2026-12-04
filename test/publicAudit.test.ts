import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicAuditGuard } from "../src/publicAudit.ts";

const limits = { perIpPerHour: 2, globalPerHour: 3, cacheMinutes: 10, maxConcurrent: 2 };

test("caps each visitor per hour, then frees up after the hour", async () => {
  let now = 0;
  const g = new PublicAuditGuard<number>(limits, () => now);
  for (let i = 0; i < 2; i++) {
    assert.equal(g.check("a"), null);
    await g.run("a", `k${i}`, async () => i);
  }
  assert.match(g.check("a") ?? "", /maximum/);
  now += 61 * 60 * 1000;
  assert.equal(g.check("a"), null);
});

test("global cap applies across visitors", async () => {
  const g = new PublicAuditGuard<number>(limits, () => 0);
  await g.run("a", "1", async () => 1);
  await g.run("b", "2", async () => 2);
  await g.run("c", "3", async () => 3);
  assert.match(g.check("d") ?? "", /busy/);
});

test("results are cached for a while", async () => {
  let now = 0;
  const g = new PublicAuditGuard<string>(limits, () => now);
  await g.run("a", "addr", async () => "report");
  assert.equal(g.cached("addr"), "report");
  now += 11 * 60 * 1000;
  assert.equal(g.cached("addr"), undefined);
});

test("partial results are not cached", async () => {
  const g = new PublicAuditGuard<{ ok: boolean }>(limits, () => 0);
  await g.run("a", "addr", async () => ({ ok: false }), (v) => v.ok);
  assert.equal(g.cached("addr"), undefined);
});
