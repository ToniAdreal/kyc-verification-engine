/**
 * Chinese resident identity card number validation (GB 11643): the 18th
 * character is an ISO 7064 MOD 11-2 check character over the first 17 digits.
 */

const WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2] as const;
const CHECK_CHARS = "10X98765432";

export function computeIdCheckChar(first17: string): string {
  if (!/^\d{17}$/.test(first17)) throw new Error("expected 17 digits");
  let sum = 0;
  for (let i = 0; i < 17; i++) sum += Number(first17[i]) * WEIGHTS[i];
  return CHECK_CHARS[sum % 11];
}

export interface ParsedIdCard {
  valid: boolean;
  regionCode: string;
  birthDate: Date;
  gender: "male" | "female";
  sequence: string;
  checkCharOk: boolean;
}

export function parseIdCard(id: string): ParsedIdCard {
  const normalized = id.trim().toUpperCase();
  if (!/^\d{17}[\dX]$/.test(normalized)) {
    throw new Error("identity card number must be 17 digits plus a check character");
  }
  const checkCharOk = computeIdCheckChar(normalized.slice(0, 17)) === normalized[17];
  const year = Number(normalized.slice(6, 10));
  const month = Number(normalized.slice(10, 12));
  const day = Number(normalized.slice(12, 14));
  const birthDate = new Date(Date.UTC(year, month - 1, day));
  const dateSane =
    birthDate.getUTCFullYear() === year &&
    birthDate.getUTCMonth() === month - 1 &&
    birthDate.getUTCDate() === day;
  const genderDigit = Number(normalized[16]);
  return {
    valid: checkCharOk && dateSane,
    regionCode: normalized.slice(0, 6),
    birthDate,
    gender: genderDigit % 2 === 1 ? "male" : "female",
    sequence: normalized.slice(14, 17),
    checkCharOk,
  };
}

export function ageInYears(birthDate: Date, now = new Date()): number {
  let age = now.getUTCFullYear() - birthDate.getUTCFullYear();
  const m = now.getUTCMonth() - birthDate.getUTCMonth();
  if (m < 0 || (m === 0 && now.getUTCDate() < birthDate.getUTCDate())) age--;
  return age;
}
