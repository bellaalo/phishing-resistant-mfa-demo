export type Clock = () => number;

export interface RateLimiter {
  /** Returns true when the call is allowed. */
  allow(key: string, limit: number, windowMs: number): boolean;
}

export function createRateLimiter(clock: Clock): RateLimiter {
  const hits = new Map<string, number[]>();
  return {
    allow(key, limit, windowMs) {
      const now = clock();
      const recent = (hits.get(key) ?? []).filter((at) => now - at < windowMs);
      if (recent.length >= limit) {
        hits.set(key, recent);
        return false;
      }
      recent.push(now);
      hits.set(key, recent);
      return true;
    },
  };
}
