// =============================================================================
// Deterministic Seeded PRNG (SplitMix32 mixer + Mulberry32 generator)
// Used exclusively for deterministic chaos scheduling, IDs, permutations,
// jitter, and fuzz mutations. Never used for cryptographic security tokens.
// =============================================================================

export class SeededPrng {
  private state: number;
  public readonly seed: number;

  constructor(seed: number) {
    const normalized = (Number.isFinite(seed) ? Math.trunc(seed) : 42) >>> 0;
    this.seed = normalized;
    // Mix initial seed via SplitMix32 avalanche so adjacent seeds (e.g. 1, 2) diverge immediately
    let z = (normalized + 0x9e3779b9) >>> 0;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    this.state = (z ^ (z >>> 16)) >>> 0;
  }

  /** Returns a deterministic uint32 in [0, 0xffffffff]. */
  nextUint32(): number {
    let t = (this.state = (this.state + 0x6d2b79f5) >>> 0);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0);
  }

  /** Returns a deterministic float in [0, 1). */
  nextFloat(): number {
    return this.nextUint32() / 0x100000000;
  }

  /** Returns a deterministic integer in [min, max] inclusive. */
  nextInt(min: number, max: number): number {
    if (max <= min) return min;
    const span = max - min + 1;
    return min + (this.nextUint32() % span);
  }

  /** Returns a deterministic lowercase hex string of length `hexChars`. */
  nextHex(hexChars: number): string {
    let out = '';
    while (out.length < hexChars) {
      out += this.nextUint32().toString(16).padStart(8, '0');
    }
    return out.slice(0, hexChars);
  }

  /** Returns a deterministic UUIDv4-shaped string (for deterministic delivery/event IDs). */
  nextDeterministicUuid(): string {
    const h = this.nextHex(32);
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
  }

  /** Returns a deterministic short ID with prefix, e.g. `evt_<12 hex>`. */
  nextId(prefix: string, hexChars = 12): string {
    return `${prefix}_${this.nextHex(hexChars)}`;
  }

  /** Picks a deterministic element from a non-empty readonly array. */
  pick<T>(items: readonly T[]): T {
    if (items.length === 0) {
      throw new Error('SeededPrng.pick called with empty array');
    }
    const idx = this.nextInt(0, items.length - 1);
    return items[idx] as T;
  }

  /** Returns a new shuffled copy of `items` using Fisher-Yates. */
  shuffle<T>(items: readonly T[]): T[] {
    const copy = [...items];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = this.nextInt(0, i);
      const tmp = copy[i]!;
      copy[i] = copy[j]!;
      copy[j] = tmp;
    }
    return copy;
  }

  /**
   * Produces a deterministic strictly out-of-order permutation of a sequence
   * (guaranteed to have at least one inversion where the terminal element arrives
   * before an earlier element so out-of-order overwrite bugs are deterministically exposed).
   */
  outOfOrderPermutation<T>(items: readonly T[]): T[] {
    if (items.length <= 1) return [...items];
    if (items.length === 2) return [items[1]!, items[0]!];
    // For 3+ items, deterministically choose a permutation where the final item is NOT last
    const candidates: T[][] = [];
    // Include reversed [last, ..., first] and rotated-terminal [last, first, middle...]
    const reversed = [...items].reverse();
    candidates.push(reversed);
    const terminalFirst = [items[items.length - 1]!, ...items.slice(0, items.length - 1)];
    candidates.push(terminalFirst);
    return this.pick(candidates);
  }

  /** Creates an independent child stream derived from this PRNG state and a salt string. */
  fork(label: string): SeededPrng {
    let hash = this.nextUint32();
    for (let i = 0; i < label.length; i++) {
      hash = Math.imul(hash ^ label.charCodeAt(i), 0x01000193) >>> 0;
    }
    return new SeededPrng(hash);
  }
}
