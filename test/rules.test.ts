import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createContext, evaluate } from "../src/rules/index.ts";
import { processTx } from "../src/pipeline.ts";
import { AlertStore } from "../src/store.ts";
import { traceFunds } from "../src/trace.ts";
import { A, config, scenarios, traceHistory, traceLabels } from "./fixtures.ts";

const rules = (tx: Parameters<typeof evaluate>[0]) => evaluate(tx, createContext(config)).map((f) => `${f.rule}:${f.severity}`);

test("program upgrade is critical", () => {
  assert.deepEqual(rules(scenarios.programUpgrade()), ["program-upgrade:critical"]);
});

test("upgrade authority hijack is critical and names the new authority", () => {
  const f = evaluate(scenarios.authorityHijack(), createContext(config));
  assert.equal(f[0].rule, "program-authority-change");
  assert.deepEqual(f[0].counterparties, [A.attacker]);
});

test("delegate approval hidden in a CPI is caught", () => {
  assert.deepEqual(rules(scenarios.delegateApprovalCpi()), ["token-delegate:high"]);
});

test("mint authority transfer is critical", () => {
  assert.deepEqual(rules(scenarios.mintAuthorityTransfer()), ["token-authority-change:critical"]);
});

test("surprise mint on watched mint is critical", () => {
  assert.deepEqual(rules(scenarios.surpriseMint()), ["token-mint:critical"]);
});

test("a launch that creates the watched mint is one low token-created alert, not a surprise mint", () => {
  assert.deepEqual(rules(scenarios.tokenLaunch()), ["token-created:low"]);
});

test("Squads threshold change is critical", () => {
  assert.deepEqual(rules(scenarios.multisigThreshold()), ["multisig-change:critical"]);
});

test("large SOL and USDC outflows are flagged", () => {
  // 300 SOL in one tx also blows the 50 SOL drain window, so both fire.
  assert.deepEqual(rules(scenarios.largeSolOutflow()), ["large-outflow:critical", "rapid-drain:critical"]);
  assert.deepEqual(rules(scenarios.largeUsdcOutflow()), ["large-outflow:high"]);
});

test("normal payments stay quiet", () => {
  assert.deepEqual(rules(scenarios.smallPayment()), []);
  assert.deepEqual(rules(scenarios.agentToDex()), []);
});

test("failed transactions are ignored", () => {
  assert.deepEqual(rules(scenarios.failedAttack()), []);
});

test("rapid drain fires once after repeated mid-size outflows", () => {
  const ctx = createContext(config);
  const hits = Array.from({ length: 8 }, () => evaluate(scenarios.drainStep(), ctx).map((f) => f.rule));
  const drains = hits.flat().filter((r) => r === "rapid-drain");
  assert.equal(drains.length, 1, "one drain alert, then cooldown");
  assert.deepEqual(hits[0], [], "first 15 SOL step alone is fine");
});

test("hijacked agent paying an unknown address is flagged", () => {
  assert.deepEqual(rules(scenarios.agentHijacked()), ["agent-off-script:high"]);
});

test("tracer follows funds to a labeled exchange and stops", async () => {
  const hops = await traceFunds([A.attacker], 0, {
    fetcher: async (a) => traceHistory[a] ?? [],
    labels: traceLabels,
  });
  assert.equal(hops.length, 2);
  assert.equal(hops[1].to, A.exchange);
  assert.equal(hops[1].label, "Exchange hot wallet (demo)");
});

test("pipeline: alert stored, notified, traced, and deduped on retry", async () => {
  delete process.env.ANTHROPIC_API_KEY;
  const store = new AlertStore(join(mkdtempSync(join(tmpdir(), "ward-")), "alerts.jsonl"));
  const sent: string[] = [];
  const deps = {
    ctx: createContext(config),
    store,
    notify: async (t: string) => void sent.push(t),
    fetcher: async (a: string) => traceHistory[a] ?? [],
  };
  const tx = scenarios.largeSolOutflow();
  const alert = await processTx(tx, deps);
  assert.ok(alert);
  assert.equal(alert.triage.severity, "critical");
  assert.equal(alert.triage.source, "rules");
  assert.equal(sent.length, 2, "alert + trace message");
  assert.match(sent[0], /CRITICAL/);
  assert.match(sent[1], /Fund trace/);
  assert.equal(await processTx(tx, deps), null, "Helius retry is deduped");
  assert.equal(store.list().length, 1);
});
