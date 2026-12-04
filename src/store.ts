// Append-only JSONL alert log. Simple, inspectable, good enough for the MVP.
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Alert } from "./types.ts";

export class AlertStore {
  private alerts: Alert[] = [];

  constructor(private path = process.env.WARD_DATA || "data/alerts.jsonl") {
    mkdirSync(dirname(this.path), { recursive: true });
    if (existsSync(this.path)) {
      for (const line of readFileSync(this.path, "utf8").split("\n")) {
        if (!line.trim()) continue;
        try {
          this.upsertMemory(JSON.parse(line));
        } catch {
          /* skip corrupt line */
        }
      }
    }
  }

  private upsertMemory(a: Alert) {
    const i = this.alerts.findIndex((x) => x.id === a.id);
    if (i >= 0) this.alerts[i] = a;
    else this.alerts.push(a);
  }

  has(id: string) {
    return this.alerts.some((a) => a.id === id);
  }

  save(a: Alert) {
    this.upsertMemory(a);
    appendFileSync(this.path, JSON.stringify(a) + "\n");
  }

  list(limit = 200): Alert[] {
    return [...this.alerts].sort((a, b) => b.timestamp - a.timestamp).slice(0, limit);
  }

  /** Rewrite the file without duplicate updates (call occasionally). */
  compact() {
    writeFileSync(this.path, this.alerts.map((a) => JSON.stringify(a)).join("\n") + "\n");
  }
}
