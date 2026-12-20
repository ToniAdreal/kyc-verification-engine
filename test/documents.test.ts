import { describe, expect, it } from "vitest";
import {
  computeCheckDigit,
  daysUntilExpiry,
  expandMrzDate,
  isDocumentExpired,
  parseTd3Mrz,
} from "../src/mrz.js";
import { ageInYears, computeIdCheckChar, parseIdCard } from "../src/idcard.js";

const LINE1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
const LINE2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";

describe("ICAO 9303 TD3 MRZ", () => {
  it("parses the ICAO specimen and passes every check digit", () => {
    const mrz = parseTd3Mrz(LINE1, LINE2);
    expect(mrz.valid).toBe(true);
    expect(mrz.checks.every((c) => c.ok)).toBe(true);
    expect(mrz.surname).toBe("ERIKSSON");
    expect(mrz.givenNames).toBe("ANNA MARIA");
    expect(mrz.documentNumber).toBe("L898902C3");
    expect(mrz.nationality).toBe("UTO");
    expect(mrz.sex).toBe("F");
  });

  it("computes check digits with 7-3-1 weights", () => {
    expect(computeCheckDigit("L898902C3")).toBe(6);
    expect(computeCheckDigit("740812")).toBe(2);
    expect(computeCheckDigit("120415")).toBe(9);
  });

  it("detects a tampered document number via field and composite checks", () => {
    const tampered = "L898902C46" + LINE2.slice(10);
    const mrz = parseTd3Mrz(LINE1, tampered);
    expect(mrz.valid).toBe(false);
    expect(mrz.checks.find((c) => c.field === "documentNumber")?.ok).toBe(false);
    expect(mrz.checks.find((c) => c.field === "composite")?.ok).toBe(false);
  });

  it("detects a tampered date of birth", () => {
    const tampered = LINE2.slice(0, 13) + "740813" + LINE2.slice(19);
    const mrz = parseTd3Mrz(LINE1, tampered);
    expect(mrz.checks.find((c) => c.field === "dateOfBirth")?.ok).toBe(false);
    expect(mrz.valid).toBe(false);
  });

  it("rejects lines that are not 44 characters", () => {
    expect(() => parseTd3Mrz("P<UTO", LINE2)).toThrow(/44/);
  });

  it("expands birth and expiry dates with the correct century rule", () => {
    const now = new Date(Date.UTC(2026, 0, 1));
    expect(expandMrzDate("740812", "birth", now).getUTCFullYear()).toBe(1974);
    expect(expandMrzDate("120415", "expiry", now).getUTCFullYear()).toBe(2012);
  });

  it("flags expired documents and counts days to expiry", () => {
    const expiry = new Date(Date.UTC(2012, 3, 15));
    expect(isDocumentExpired(expiry, new Date(Date.UTC(2026, 0, 1)))).toBe(true);
    expect(isDocumentExpired(expiry, new Date(Date.UTC(2011, 0, 1)))).toBe(false);
    expect(daysUntilExpiry(expiry, new Date(Date.UTC(2012, 3, 5)))).toBe(10);
  });
});

describe("Chinese identity card (ISO 7064 MOD 11-2)", () => {
  it("validates the canonical example and parses birth date and gender", () => {
    const id = parseIdCard("11010519491231002X");
    expect(id.valid).toBe(true);
    expect(id.checkCharOk).toBe(true);
    expect(id.birthDate.toISOString().slice(0, 10)).toBe("1949-12-31");
    expect(id.gender).toBe("female");
    expect(id.regionCode).toBe("110105");
  });

  it("rejects a wrong check character", () => {
    const id = parseIdCard("110105194912310021");
    expect(id.checkCharOk).toBe(false);
    expect(id.valid).toBe(false);
  });

  it("derives male gender from an odd sequence digit", () => {
    const base = "11010519491231001";
    const id = parseIdCard(base + computeIdCheckChar(base));
    expect(id.valid).toBe(true);
    expect(id.gender).toBe("male");
  });

  it("computes age with birthday boundary handling", () => {
    const birth = new Date(Date.UTC(2000, 5, 15));
    expect(ageInYears(birth, new Date(Date.UTC(2026, 5, 14)))).toBe(25);
    expect(ageInYears(birth, new Date(Date.UTC(2026, 5, 15)))).toBe(26);
  });
});
