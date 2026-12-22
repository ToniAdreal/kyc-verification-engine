/**
 * Sanctions / PEP name-screening engine over a local, versioned watchlist.
 * Matching combines normalized token containment with a Levenshtein-based
 * full-name similarity, so transliteration and word-order variants still
 * surface with an evidence score. The bundled list is illustrative sample
 * data only; production use requires a licensed list feed.
 */

export type WatchlistCategory = "sanctions" | "pep" | "adverse-media";

export interface WatchlistEntry {
  id: string;
  name: string;
  aliases?: string[];
  category: WatchlistCategory;
  program?: string;
}

export interface ScreeningHit {
  entryId: string;
  matchedName: string;
  category: WatchlistCategory;
  score: number;
  matchedTokens: string[];
  editDistance: number;
}

export interface ScreeningResult {
  hits: ScreeningHit[];
  listVersion: string;
  screenedName: string;
  threshold: number;
}

export function normalizeName(name: string): string {
  return name
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function tokenize(name: string): string[] {
  const n = normalizeName(name);
  return n === "" ? [] : n.split(" ");
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  let curr = new Array<number>(n + 1);
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[n];
}

/** Similarity in [0,1]: max of token containment and edit-distance ratio. */
export function nameSimilarity(a: string, b: string): { score: number; matchedTokens: string[]; editDistance: number } {
  const ta = tokenize(a);
  const tb = tokenize(b);
  const setB = new Set(tb);
  const matchedTokens = ta.filter((t) => setB.has(t));
  const containment = ta.length === 0 || tb.length === 0 ? 0 : matchedTokens.length / Math.min(ta.length, tb.length);
  const na = normalizeName(a);
  const nb = normalizeName(b);
  const dist = levenshtein(na, nb);
  const ratio = na.length === 0 && nb.length === 0 ? 1 : 1 - dist / Math.max(na.length, nb.length);
  return { score: Math.max(containment, ratio), matchedTokens, editDistance: dist };
}

export class Watchlist {
  private entries: WatchlistEntry[] = [];
  version = "unloaded";

  /** Hot-reload the list; every screening result records the version used. */
  load(entries: WatchlistEntry[], version: string): void {
    const seen = new Set<string>();
    for (const e of entries) {
      if (seen.has(e.id)) throw new Error(`duplicate watchlist entry id ${e.id}`);
      seen.add(e.id);
    }
    this.entries = entries.map((e) => ({ ...e, aliases: e.aliases ? [...e.aliases] : undefined }));
    this.version = version;
  }

  /** Deep-copied entry snapshot, for version diffing / re-screening. */
  snapshotEntries(): WatchlistEntry[] {
    return this.entries.map((e) => ({ ...e, aliases: e.aliases ? [...e.aliases] : undefined }));
  }

  get size(): number {
    return this.entries.length;
  }

  screen(name: string, threshold = 0.85): ScreeningResult {
    const hits: ScreeningHit[] = [];
    for (const entry of this.entries) {
      const candidates = [entry.name, ...(entry.aliases ?? [])];
      let best: { score: number; matchedTokens: string[]; editDistance: number } | null = null;
      let bestName = entry.name;
      for (const cand of candidates) {
        const s = nameSimilarity(name, cand);
        if (!best || s.score > best.score) {
          best = s;
          bestName = cand;
        }
      }
      if (best && best.score >= threshold) {
        hits.push({
          entryId: entry.id,
          matchedName: bestName,
          category: entry.category,
          score: best.score,
          matchedTokens: best.matchedTokens,
          editDistance: best.editDistance,
        });
      }
    }
    hits.sort((x, y) => y.score - x.score);
    return { hits, listVersion: this.version, screenedName: name, threshold };
  }
}

/** Illustrative sample data. NOT a real sanctions or PEP list. */
export const SAMPLE_WATCHLIST: WatchlistEntry[] = [
  { id: "SMP-001", name: "Viktor Petrov", aliases: ["Victor Petroff"], category: "sanctions", program: "SAMPLE" },
  { id: "SMP-002", name: "Maria Garcia Lopez", category: "pep", program: "SAMPLE" },
  { id: "SMP-003", name: "Ahmed Al Rashid", aliases: ["Ahmad Alrashid"], category: "sanctions", program: "SAMPLE" },
  { id: "SMP-004", name: "John Smith", category: "adverse-media", program: "SAMPLE" },
];
