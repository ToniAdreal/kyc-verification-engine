/**
 * ICAO 9303 TD3 (passport) machine-readable zone parsing and check-digit
 * verification. Check digits use the 7-3-1 weighting over character values
 * (0-9 as-is, A-Z as 10-35, filler '<' as 0), summed mod 10.
 */

const WEIGHTS = [7, 3, 1] as const;

export function mrzCharValue(ch: string): number {
  if (ch >= "0" && ch <= "9") return ch.charCodeAt(0) - 48;
  if (ch >= "A" && ch <= "Z") return ch.charCodeAt(0) - 55;
  if (ch === "<") return 0;
  throw new Error(`invalid MRZ character: ${JSON.stringify(ch)}`);
}

export function computeCheckDigit(field: string): number {
  let sum = 0;
  for (let i = 0; i < field.length; i++) {
    sum += mrzCharValue(field[i]) * WEIGHTS[i % 3];
  }
  return sum % 10;
}

export interface MrzCheckResult {
  field: string;
  expected: number;
  actual: number;
  ok: boolean;
}

export interface ParsedMrz {
  documentType: string;
  issuingState: string;
  surname: string;
  givenNames: string;
  documentNumber: string;
  nationality: string;
  dateOfBirth: string; // YYMMDD as printed
  sex: string;
  expiryDate: string; // YYMMDD as printed
  personalNumber: string;
  checks: MrzCheckResult[];
  valid: boolean;
}

function check(field: string, data: string, digitChar: string): MrzCheckResult {
  const expected = computeCheckDigit(data);
  const actual = digitChar >= "0" && digitChar <= "9" ? Number(digitChar) : -1;
  return { field, expected, actual, ok: expected === actual };
}

/** Parse a TD3 MRZ given as two 44-character lines. Throws on malformed input. */
export function parseTd3Mrz(line1: string, line2: string): ParsedMrz {
  if (line1.length !== 44 || line2.length !== 44) {
    throw new Error("TD3 MRZ lines must be exactly 44 characters");
  }
  const documentType = line1.slice(0, 2).replace(/</g, "");
  const issuingState = line1.slice(2, 5);
  const nameField = line1.slice(5, 44);
  const [surnameRaw, givenRaw = ""] = nameField.split("<<");
  const surname = surnameRaw.replace(/</g, " ").trim();
  const givenNames = givenRaw.replace(/</g, " ").trim();

  const documentNumber = line2.slice(0, 9);
  const nationality = line2.slice(10, 13);
  const dateOfBirth = line2.slice(13, 19);
  const sex = line2[20];
  const expiryDate = line2.slice(21, 27);
  const personalNumber = line2.slice(28, 42);

  const compositeData =
    line2.slice(0, 10) + line2.slice(13, 20) + line2.slice(21, 28) + line2.slice(28, 43);

  const checks: MrzCheckResult[] = [
    check("documentNumber", documentNumber, line2[9]),
    check("dateOfBirth", dateOfBirth, line2[19]),
    check("expiryDate", expiryDate, line2[27]),
    check("personalNumber", personalNumber, line2[42]),
    check("composite", compositeData, line2[43]),
  ];

  return {
    documentType,
    issuingState,
    surname,
    givenNames,
    documentNumber: documentNumber.replace(/</g, ""),
    nationality,
    dateOfBirth,
    sex,
    expiryDate,
    personalNumber: personalNumber.replace(/</g, ""),
    checks,
    valid: checks.every((c) => c.ok),
  };
}

/** Expand a YYMMDD MRZ date. Birth dates: YY > current two-digit year => 19YY. */
export function expandMrzDate(yymmdd: string, kind: "birth" | "expiry", now = new Date()): Date {
  const yy = Number(yymmdd.slice(0, 2));
  const mm = Number(yymmdd.slice(2, 4));
  const dd = Number(yymmdd.slice(4, 6));
  let year: number;
  if (kind === "birth") {
    year = yy > now.getUTCFullYear() % 100 ? 1900 + yy : 2000 + yy;
  } else {
    year = 2000 + yy;
  }
  return new Date(Date.UTC(year, mm - 1, dd));
}

export function isDocumentExpired(expiry: Date, now = new Date()): boolean {
  return expiry.getTime() < now.getTime();
}

export function daysUntilExpiry(expiry: Date, now = new Date()): number {
  return Math.floor((expiry.getTime() - now.getTime()) / 86_400_000);
}
