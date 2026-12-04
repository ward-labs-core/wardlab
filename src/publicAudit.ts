// Guards for the free public quantum audit (wardlab.lol/quantum).
// Each audit costs several RPC calls, so: per-visitor and global hourly caps, a short cache,
// and a small concurrency limit. All in memory; a restart simply resets the counters.

export interface PublicAuditLimits {
  perIpPerHour: number;
  globalPerHour: number;
  cacheMinutes: number;
  maxConcurrent: number;
}

export const DEFAULT_LIMITS: PublicAuditLimits = {
  perIpPerHour: Number(process.env.PUBLIC_AUDIT_PER_IP_HOUR || 10),
  globalPerHour: Number(process.env.PUBLIC_AUDIT_PER_HOUR || 120),
  cacheMinutes: 10,
  maxConcurrent: 2,
};

const HOUR = 60 * 60 * 1000;

export class PublicAuditGuard<T> {
  private hits = new Map<string, number[]>();
  private global: number[] = [];
  private cache = new Map<string, { at: number; value: T }>();
  private running = 0;

  constructor(private limits: PublicAuditLimits = DEFAULT_LIMITS, private now: () => number = Date.now) {}

  private prune(list: number[]): number[] {
    const cutoff = this.now() - HOUR;
    return list.filter((t) => t > cutoff);
  }

  cached(key: string): T | undefined {
    const c = this.cache.get(key);
    if (c && this.now() - c.at < this.limits.cacheMinutes * 60_000) return c.value;
    if (c) this.cache.delete(key);
    return undefined;
  }

  /** Returns null when allowed, or a reason the visitor should see. Cached results don't count. */
  check(ip: string): string | null {
    this.global = this.prune(this.global);
    const mine = this.prune(this.hits.get(ip) ?? []);
    this.hits.set(ip, mine);
    if (mine.length >= this.limits.perIpPerHour) return "You've run the maximum audits for this hour. Try again later.";
    if (this.global.length >= this.limits.globalPerHour) return "The free audit is busy right now. Try again in a few minutes.";
    if (this.running >= this.limits.maxConcurrent) return "The free audit is busy right now. Try again in a few seconds.";
    return null;
  }

  async run(ip: string, key: string, fn: () => Promise<T>, shouldCache: (v: T) => boolean = () => true): Promise<T> {
    const t = this.now();
    this.hits.get(ip)?.push(t) ?? this.hits.set(ip, [t]);
    this.global.push(t);
    this.running++;
    try {
      const value = await fn();
      if (shouldCache(value)) this.cache.set(key, { at: this.now(), value });
      if (this.cache.size > 2000) this.cache.delete(this.cache.keys().next().value as string);
      return value;
    } finally {
      this.running--;
    }
  }
}
