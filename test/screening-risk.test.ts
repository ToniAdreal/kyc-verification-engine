import { describe, expect, it } from "vitest";
import { Watchlist, SAMPLE_WATCHLIST, levenshtein, nameSimilarity, normalizeName } from "../src/screening.js";
import { assessRisk } from "../src/risk.js";

function loadedList(): Watchlist {
  const wl = new Watchlist();
  wl.load(SAMPLE_WATCHLIST, "sample-v1");
  return wl;
}

describe("name screening", () => {
  it("hits an exact sanctions name with score 1 and evidence", () => {
    const res = loadedList().screen("Viktor Petrov");
    expect(res.hits).toHaveLength(1);
    expect(res.hits[0].entryId).toBe("SMP-001");
    expect(res.hits[0].score).toBe(1);
    expect(res.hits[0].matchedTokens).toEqual(["viktor", "petrov"]);
    expect(res.listVersion).toBe("sample-v1");
  });

  it("hits through an alias", () => {
    const res = loadedList().screen("Victor Petroff");
    expect(res.hits[0]?.entryId).toBe("SMP-001");
    expect(res.hits[0]?.matchedName).toBe("Victor Petroff");
  });

  it("hits a one-edit transliteration variant above threshold", () => {
    const res = loadedList().screen("Viktor Petrow");
    expect(res.hits[0]?.entryId).toBe("SMP-001");
    expect(res.hits[0]?.editDistance).toBe(1);
    expect(res.hits[0]?.score).toBeGreaterThanOrEqual(0.85);
  });

  it("returns no hits for an unrelated name", () => {
    expect(loadedList().screen("Anna Maria Eriksson").hits).toHaveLength(0);
  });

  it("normalizes case, punctuation and diacritics before matching", () => {
    expect(normalizeName("  José   GARCÍA-López ")).toBe("jose garcia lopez");
    const res = loadedList().screen("MARIA garcia LOPEZ");
    expect(res.hits[0]?.entryId).toBe("SMP-002");
  });

  it("records the hot-reloaded list version on every result", () => {
    const wl = loadedList();
    wl.load([], "sample-v2");
    const res = wl.screen("Viktor Petrov");
    expect(res.listVersion).toBe("sample-v2");
    expect(res.hits).toHaveLength(0);
  });

  it("computes Levenshtein distance and token containment", () => {
    expect(levenshtein("kitten", "sitting")).toBe(3);
    expect(nameSimilarity("Maria Garcia", "Maria Garcia Lopez").score).toBe(1);
  });
});

const CLEAN = {
  documentValid: true,
  documentExpired: false,
  daysToExpiry: 400,
  screeningScore: 0,
  ageYears: 30,
  nameConsistency: 1,
  dobConsistent: true,
};

describe("risk scoring", () => {
  it("scores a clean applicant low with no reasons", () => {
    const r = assessRisk(CLEAN);
    expect(r.score).toBe(0);
    expect(r.band).toBe("low");
    expect(r.reasons).toHaveLength(0);
  });

  it("routes a high screening hit to the high band with its reason code", () => {
    const r = assessRisk({ ...CLEAN, screeningScore: 1 });
    expect(r.band).toBe("high");
    expect(r.reasons.map((x) => x.code)).toContain("SCREENING_HIT_HIGH");
  });

  it("combines medium signals into the medium band", () => {
    const r = assessRisk({ ...CLEAN, daysToExpiry: 30, nameConsistency: 0.5 });
    expect(r.score).toBe(35);
    expect(r.band).toBe("medium");
    expect(r.reasons.map((x) => x.code)).toEqual(["DOC_EXPIRING_SOON", "NAME_MISMATCH"]);
  });

  it("flags underage applicants and failed document checks", () => {
    const r = assessRisk({ ...CLEAN, ageYears: 16, documentValid: false });
    expect(r.reasons.map((x) => x.code)).toEqual(["DOC_CHECK_FAILED", "UNDERAGE"]);
    expect(r.band).toBe("high");
  });

  it("does not double-count expiry-soon when the document is expired", () => {
    const r = assessRisk({ ...CLEAN, documentExpired: true, daysToExpiry: -10 });
    expect(r.reasons.map((x) => x.code)).toEqual(["DOC_EXPIRED"]);
  });
});
