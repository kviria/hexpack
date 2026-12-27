import { DEFAULT_CACHE_MAX_BYTES, type CacheStats } from "./types.js";

/** Bounded byte-budget LRU cache backed by Map insertion order. */
export class ByteLruCache<V> {
  private readonly map = new Map<string, { value: V; bytes: number }>();
  private totalBytes = 0;
  private hitCount = 0;
  private missCount = 0;
  private evictionCount = 0;

  constructor(private readonly maxBytesLimit: number) {}

  get byteSize(): number {
    return this.totalBytes;
  }

  get maxBytes(): number {
    return this.maxBytesLimit;
  }

  get size(): number {
    return this.map.size;
  }

  get(key: string): V | undefined {
    const entry = this.map.get(key);
    if (!entry) {
      this.missCount += 1;
      return undefined;
    }
    this.hitCount += 1;
    this.map.delete(key);
    this.map.set(key, entry);
    return entry.value;
  }

  set(key: string, value: V, bytes: number): void {
    if (this.maxBytesLimit <= 0) return;
    const cost = Math.max(1, bytes);
    const existing = this.map.get(key);
    if (existing) {
      this.map.delete(key);
      this.totalBytes -= existing.bytes;
    }
    if (cost > this.maxBytesLimit) return;
    this.map.set(key, { value, bytes: cost });
    this.totalBytes += cost;
    for (const [oldestKey, oldest] of this.map) {
      if (this.totalBytes <= this.maxBytesLimit) break;
      this.map.delete(oldestKey);
      this.totalBytes -= oldest.bytes;
      this.evictionCount += 1;
    }
  }

  stats(): CacheStats {
    return {
      hits: this.hitCount,
      misses: this.missCount,
      evictions: this.evictionCount,
      entries: this.map.size,
      byteSize: this.totalBytes,
      maxBytes: this.maxBytesLimit,
    };
  }

  resetStats(): void {
    this.hitCount = 0;
    this.missCount = 0;
    this.evictionCount = 0;
  }

  delete(key: string): boolean {
    const existing = this.map.get(key);
    if (!existing) return false;
    this.map.delete(key);
    this.totalBytes -= existing.bytes;
    return true;
  }

  deleteIf(key: string, predicate: (value: V) => boolean): boolean {
    const existing = this.map.get(key);
    if (!existing || !predicate(existing.value)) return false;
    this.map.delete(key);
    this.totalBytes -= existing.bytes;
    return true;
  }

  deletePrefix(prefix: string): void {
    for (const [key, entry] of this.map) {
      if (key.startsWith(prefix)) {
        this.map.delete(key);
        this.totalBytes -= entry.bytes;
      }
    }
  }

  clear(): void {
    this.map.clear();
    this.totalBytes = 0;
  }
}

/**
 * Pure-data bounded LRU directory cache safe to share across requests and archives
 * (including request-isolated edge runtimes, since it stores zero in-flight I/O promises).
 */
export class HexPackCache {
  readonly store: ByteLruCache<unknown>;

  constructor(maxBytes = DEFAULT_CACHE_MAX_BYTES) {
    this.store = new ByteLruCache<unknown>(maxBytes);
  }

  get byteSize(): number {
    return this.store.byteSize;
  }

  get maxBytes(): number {
    return this.store.maxBytes;
  }

  get size(): number {
    return this.store.size;
  }

  /** Return cumulative hit/miss/eviction counters and current occupancy. */
  stats(): CacheStats {
    return this.store.stats();
  }

  /** Reset cumulative hit/miss/eviction counters without evicting cached entries. */
  resetStats(): void {
    this.store.resetStats();
  }

  /** Evict all cached entries associated with one archive `cacheKey`. */
  evict(cacheKey: string): void {
    this.store.deletePrefix(`${cacheKey}\0`);
  }

  clear(): void {
    this.store.clear();
  }
}

interface InFlight<V> {
  readonly promise: Promise<V>;
  readonly controller: AbortController;
  waiters: number;
}

function createAbortError(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  if (reason instanceof Error) return reason;
  if (typeof DOMException !== "undefined") {
    return new DOMException("The operation was aborted", "AbortError");
  }
  const err = new Error("The operation was aborted");
  err.name = "AbortError";
  return err;
}

/**
 * Singleflight cache that optionally shares in-flight promises across concurrent callers while
 * keeping each caller's `AbortSignal` isolated. Set `deduplicateInFlight = false` in
 * request-isolated runtimes where concurrent requests must not await each other's I/O promises.
 */
export class SharedPromiseCache<V> {
  private readonly lru: ByteLruCache<V>;
  private readonly inFlight = new Map<string, InFlight<V>>();
  private readonly deduplicateInFlight: boolean;

  constructor(maxBytesOrLru: number | ByteLruCache<V>, deduplicateInFlight = true) {
    this.lru =
      typeof maxBytesOrLru === "number" ? new ByteLruCache<V>(maxBytesOrLru) : maxBytesOrLru;
    this.deduplicateInFlight = deduplicateInFlight;
  }

  get byteSize(): number {
    return this.lru.byteSize;
  }

  peek(key: string): V | undefined {
    return this.lru.get(key);
  }

  set(key: string, value: V, bytes: number): void {
    this.lru.set(key, value, bytes);
  }

  delete(key: string): boolean {
    const removed = this.lru.delete(key);
    const flight = this.inFlight.get(key);
    if (flight) {
      flight.controller.abort();
      this.inFlight.delete(key);
    }
    return removed;
  }

  deleteIf(key: string, predicate: (value: V) => boolean): boolean {
    return this.lru.deleteIf(key, predicate);
  }

  deletePrefix(prefix: string): void {
    this.lru.deletePrefix(prefix);
    for (const [k, entry] of this.inFlight) {
      if (k.startsWith(prefix)) {
        entry.controller.abort();
        this.inFlight.delete(k);
      }
    }
  }

  clear(): void {
    this.lru.clear();
    for (const entry of this.inFlight.values()) {
      entry.controller.abort();
    }
    this.inFlight.clear();
  }

  async getOrLoad(
    key: string,
    loader: (internalSignal?: AbortSignal) => Promise<{ readonly value: V; readonly bytes: number }>,
    callerSignal?: AbortSignal,
  ): Promise<{ readonly value: V; readonly fromCache: boolean }> {
    if (callerSignal?.aborted) {
      throw createAbortError(callerSignal);
    }

    const cached = this.lru.get(key);
    if (cached !== undefined) {
      return { value: cached, fromCache: true };
    }

    // Request-isolated mode: execute loader directly in caller's own I/O context (zero shared promises).
    if (!this.deduplicateInFlight) {
      const { value, bytes } = await loader(callerSignal);
      this.lru.set(key, value, bytes);
      return { value, fromCache: false };
    }

    let flight = this.inFlight.get(key);
    if (!flight) {
      const controller = new AbortController();
      const promise = loader(controller.signal)
        .then(({ value, bytes }) => {
          this.lru.set(key, value, bytes);
          return value;
        })
        .finally(() => {
          if (this.inFlight.get(key)?.promise === promise) {
            this.inFlight.delete(key);
          }
        });
      // Prevent unhandled rejection if all waiters abort before settlement.
      promise.catch(() => undefined);
      flight = { promise, controller, waiters: 0 };
      this.inFlight.set(key, flight);
    }

    flight.waiters += 1;
    const activeFlight = flight;

    const releaseWaiter = (): void => {
      activeFlight.waiters -= 1;
      if (activeFlight.waiters <= 0) {
        activeFlight.controller.abort();
      }
    };

    if (!callerSignal) {
      try {
        const value = await activeFlight.promise;
        return { value, fromCache: false };
      } finally {
        activeFlight.waiters -= 1;
      }
    }

    return new Promise<{ readonly value: V; readonly fromCache: boolean }>((resolve, reject) => {
      let settled = false;

      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        releaseWaiter();
        reject(createAbortError(callerSignal));
      };

      callerSignal.addEventListener("abort", onAbort, { once: true });

      activeFlight.promise.then(
        (value) => {
          if (settled) return;
          settled = true;
          callerSignal.removeEventListener("abort", onAbort);
          activeFlight.waiters -= 1;
          resolve({ value, fromCache: false });
        },
        (err: unknown) => {
          if (settled) return;
          settled = true;
          callerSignal.removeEventListener("abort", onAbort);
          activeFlight.waiters -= 1;
          reject(err);
        },
      );
    });
  }
}
