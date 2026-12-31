interface CacheEntry {
  data: unknown;
  ts: number;
}

const MAX_CACHE_ENTRIES = 16;
const SWEEP_AGE_MS = 60_000;
const STORE = new Map<string, CacheEntry>();
const IN_FLIGHT = new Map<string, Promise<unknown>>();
const CLEAR_LISTENERS = new Set<() => void>();

function sweepExpired(maxAgeMs = SWEEP_AGE_MS): void {
  const now = Date.now();
  for (const [k, entry] of STORE.entries()) {
    if (now - entry.ts > maxAgeMs) {
      STORE.delete(k);
    }
  }
}

if (typeof document !== "undefined") {
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      sweepExpired();
    }
  });
}

export function getCached<T>(key: string, maxAgeMs = 60_000): T | undefined {
  const entry = STORE.get(key);
  if (!entry) return undefined;
  if (Date.now() - entry.ts > maxAgeMs) {
    STORE.delete(key);
    return undefined;
  }
  // Refresh LRU order on read.
  STORE.delete(key);
  STORE.set(key, entry);
  return entry.data as T;
}

export function setCached<T>(key: string, data: T): void {
  if (STORE.has(key)) {
    STORE.delete(key);
  } else if (STORE.size >= MAX_CACHE_ENTRIES) {
    sweepExpired();
    if (STORE.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = STORE.keys().next().value;
      if (oldestKey !== undefined) {
        STORE.delete(oldestKey);
      }
    }
  }
  STORE.set(key, { data, ts: Date.now() });
}

export function cachedFetch<T>(
  key: string,
  fetcher: () => Promise<T>,
  maxAgeMs = 30_000,
): Promise<T> {
  const cached = getCached<T>(key, maxAgeMs);
  if (cached !== undefined) {
    return Promise.resolve(cached);
  }
  const existing = IN_FLIGHT.get(key) as Promise<T> | undefined;
  if (existing) {
    return existing;
  }
  const promise = fetcher()
    .then((data) => {
      setCached(key, data);
      return data;
    })
    .finally(() => {
      IN_FLIGHT.delete(key);
    });
  IN_FLIGHT.set(key, promise);
  return promise;
}

export function invalidateCache(prefix: string): void {
  for (const key of STORE.keys()) {
    if (key.startsWith(prefix)) {
      STORE.delete(key);
    }
  }
  for (const key of IN_FLIGHT.keys()) {
    if (key.startsWith(prefix)) {
      IN_FLIGHT.delete(key);
    }
  }
}

export function clearAllCache(): void {
  STORE.clear();
  IN_FLIGHT.clear();
  for (const listener of CLEAR_LISTENERS) {
    listener();
  }
}

export function subscribeCacheClear(listener: () => void): () => void {
  CLEAR_LISTENERS.add(listener);
  return () => {
    CLEAR_LISTENERS.delete(listener);
  };
}
