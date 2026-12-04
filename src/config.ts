import { readFileSync } from "node:fs";
import type { WardConfig } from "./types.ts";

const BASE58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export function loadConfig(path = process.env.WARD_CONFIG || "ward.config.json"): WardConfig {
  // On hosts like Railway, paste the whole config into the WARD_CONFIG_JSON variable instead of a file.
  const raw = process.env.WARD_CONFIG_JSON || readFileSync(path, "utf8");
  const cfg = JSON.parse(raw) as WardConfig;
  if (!cfg.watch?.length) throw new Error(`${path}: "watch" must list at least one address`);
  for (const w of cfg.watch) {
    if (!BASE58.test(w.address)) throw new Error(`${path}: "${w.label}" has an invalid Solana address`);
  }
  cfg.project ||= "My project";
  return cfg;
}
