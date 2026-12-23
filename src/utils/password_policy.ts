/**
 * Centralized CCK Password Policy (NIST SP 800-63B aligned).
 *
 * - Minimum: 15 Unicode code points for password-only authentication.
 * - Maximum: 128 Unicode code points (supports long passphrases; never truncated).
 * - No arbitrary character-class composition requirements.
 * - Rejects known common/compromised passwords and trivial single-character repeats.
 * - Existing stored scrypt hashes are never invalidated or forcibly reset.
 */

export const PASSWORD_POLICY_MIN_LENGTH = 15;
export const PASSWORD_POLICY_MAX_LENGTH = 128;

// Curated offline blocklist of widely breached/common passwords and phrases.
// Always compared case-insensitively with leading/trailing whitespace preserved during length checks.
const COMMON_COMPROMISED_PASSWORDS = new Set<string>([
  '123456789012345',
  '1234567890123456',
  '12345678901234567890',
  'password1234567',
  'password12345678',
  'passwordpassword',
  'qwertyuiopasdfg',
  'qwertyuiopasdfgh',
  'letmeinletmein1',
  'welcome12345678',
  'adminadminadmin',
  'administrator12',
  'changeme1234567',
  'iloveyouiloveyou',
  'correct horse battery staple',
  'this is my password',
  'aaaaaaaaaaaaaaaa',
  '000000000000000',
  '111111111111111',
  'passphrase12345',
  'supersecretpassword',
  'defaultpassword',
  'cckpassword1234',
  'causalcontinuity',
]);

export type PasswordValidationErrorCode =
  | 'PASSWORD_REQUIRED'
  | 'WEAK_PASSWORD'
  | 'PASSWORD_TOO_LONG'
  | 'COMMON_PASSWORD';

export type PasswordValidationResult =
  | { ok: true; codePoints: number }
  | { ok: false; error: PasswordValidationErrorCode; detail: string; codePoints: number };

export function countUnicodeCodePoints(value: string): number {
  return Array.from(value).length;
}

export function validatePasswordPolicy(
  rawPassword: unknown,
  options?: { contextLabel?: string },
): PasswordValidationResult {
  const label = options?.contextLabel || 'Password';
  if (typeof rawPassword !== 'string' || rawPassword.length === 0) {
    return {
      ok: false,
      error: 'PASSWORD_REQUIRED',
      detail: `${label} is required (minimum ${PASSWORD_POLICY_MIN_LENGTH} characters).`,
      codePoints: 0,
    };
  }

  // Deliberately count Unicode code points so surrogate pairs (e.g. emoji/non-BMP chars)
  // and international scripts are measured consistently across TypeScript and Python.
  // Never truncate or normalize/mutate the user's passphrase before hashing.
  const codePoints = countUnicodeCodePoints(rawPassword);

  if (codePoints < PASSWORD_POLICY_MIN_LENGTH) {
    return {
      ok: false,
      error: 'WEAK_PASSWORD',
      detail: `${label} must be at least ${PASSWORD_POLICY_MIN_LENGTH} characters (received ${codePoints}). Passphrases are supported up to ${PASSWORD_POLICY_MAX_LENGTH} characters.`,
      codePoints,
    };
  }

  if (codePoints > PASSWORD_POLICY_MAX_LENGTH) {
    return {
      ok: false,
      error: 'PASSWORD_TOO_LONG',
      detail: `${label} must not exceed ${PASSWORD_POLICY_MAX_LENGTH} characters (passwords are never truncated).`,
      codePoints,
    };
  }

  const normalized = rawPassword.trim().toLowerCase();
  const normalizedCollapsed = normalized.replace(/[\s_-]+/g, ' ');
  if (
    COMMON_COMPROMISED_PASSWORDS.has(normalized) ||
    COMMON_COMPROMISED_PASSWORDS.has(normalizedCollapsed) ||
    new Set(Array.from(rawPassword)).size <= 2
  ) {
    return {
      ok: false,
      error: 'COMMON_PASSWORD',
      detail: `${label} is too common or predictable. Choose a unique passphrase of at least ${PASSWORD_POLICY_MIN_LENGTH} characters.`,
      codePoints,
    };
  }

  return { ok: true, codePoints };
}
