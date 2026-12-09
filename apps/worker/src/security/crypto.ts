const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const PBKDF2_ITERATIONS = 100_000 as const;
export const PBKDF2_HASH_VERSION = 'v1' as const;

const PBKDF2_SALT_BYTES = 16;
const PBKDF2_KEY_BITS = 256;
const PBKDF2_KEY_BYTES = PBKDF2_KEY_BITS / 8;

const AES_KEY_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_VERSION = 'v1';

export interface HashedPassword {
  hash: string;
  salt: string;
  iterations: typeof PBKDF2_ITERATIONS;
  hashVersion: typeof PBKDF2_HASH_VERSION;
}

export interface StoredPasswordHash {
  hash: string;
  salt: string;
  iterations: number;
  hashVersion: string;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

function tryHexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function decodeBase64Strict(input: string): Uint8Array<ArrayBuffer> {
  if (input.length === 0 || input.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(input)) {
    throw new Error('Invalid base64 encoding');
  }
  const binary = atob(input);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (encodeBase64(bytes) !== input) {
    throw new Error('Non-canonical base64 encoding');
  }
  return bytes;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (
    a.byteLength === b.byteLength &&
    a.byteLength > 0 &&
    typeof crypto.subtle.timingSafeEqual === 'function'
  ) {
    return crypto.subtle.timingSafeEqual(a, b);
  }
  const maxLen = Math.max(a.byteLength, b.byteLength);
  let diff = a.byteLength ^ b.byteLength;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

async function derivePbkdf2Bits(
  password: string,
  saltBytes: Uint8Array<ArrayBuffer>,
  iterations: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    PBKDF2_KEY_BITS,
  );
  return new Uint8Array(derived);
}

export async function hashPassword(password: string, saltHex?: string): Promise<HashedPassword> {
  let saltBytes: Uint8Array<ArrayBuffer>;
  if (saltHex !== undefined) {
    const parsed = tryHexToBytes(saltHex);
    if (!parsed) {
      throw new Error('Invalid saltHex: expected non-empty even-length hex string');
    }
    saltBytes = parsed;
  } else {
    saltBytes = new Uint8Array(new ArrayBuffer(PBKDF2_SALT_BYTES));
    crypto.getRandomValues(saltBytes);
  }

  const derived = await derivePbkdf2Bits(password, saltBytes, PBKDF2_ITERATIONS);
  return {
    hash: bytesToHex(derived),
    salt: bytesToHex(saltBytes),
    iterations: PBKDF2_ITERATIONS,
    hashVersion: PBKDF2_HASH_VERSION,
  };
}

export async function verifyPassword(
  password: string,
  stored: StoredPasswordHash,
): Promise<boolean> {
  if (
    !stored ||
    stored.hashVersion !== PBKDF2_HASH_VERSION ||
    !Number.isSafeInteger(stored.iterations) ||
    stored.iterations !== PBKDF2_ITERATIONS
  ) {
    return false;
  }

  const saltBytes = tryHexToBytes(stored.salt);
  const expectedHashBytes = tryHexToBytes(stored.hash);
  if (!saltBytes || !expectedHashBytes || expectedHashBytes.byteLength !== PBKDF2_KEY_BYTES) {
    return false;
  }

  const derived = await derivePbkdf2Bits(password, saltBytes, stored.iterations);
  return constantTimeEqual(derived, expectedHashBytes);
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

async function importAesMasterKey(
  masterKeyBase64: string,
  usages: ('encrypt' | 'decrypt')[],
): Promise<CryptoKey> {
  let keyBytes: Uint8Array<ArrayBuffer>;
  try {
    keyBytes = decodeBase64Strict(masterKeyBase64);
  } catch {
    throw new Error('Invalid master key: expected 32 bytes after base64 decoding');
  }
  if (keyBytes.byteLength !== AES_KEY_BYTES) {
    throw new Error('Invalid master key: expected 32 bytes after base64 decoding');
  }
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, usages);
}

function assertNonEmptyAad(aad: string): Uint8Array<ArrayBuffer> {
  if (typeof aad !== 'string' || aad.length === 0) {
    throw new Error('Invalid AAD: expected a non-empty record-scoped string');
  }
  const encoded = textEncoder.encode(aad);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

export async function encryptSecret(
  masterKeyBase64: string,
  plaintext: string,
  aad: string,
): Promise<string> {
  const additionalData = assertNonEmptyAad(aad);
  const key = await importAesMasterKey(masterKeyBase64, ['encrypt']);
  const iv = new Uint8Array(new ArrayBuffer(AES_GCM_IV_BYTES));
  crypto.getRandomValues(iv);

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData,
      tagLength: AES_GCM_TAG_BYTES * 8,
    },
    key,
    textEncoder.encode(plaintext),
  );

  return `${ENVELOPE_VERSION}:${encodeBase64(iv)}:${encodeBase64(new Uint8Array(ciphertext))}`;
}

export async function decryptSecret(
  masterKeyBase64: string,
  encoded: string,
  aad: string,
): Promise<string> {
  const additionalData = assertNonEmptyAad(aad);
  const key = await importAesMasterKey(masterKeyBase64, ['decrypt']);

  const parts = encoded.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted secret format');
  }
  const [version, ivB64, ctB64] = parts as [string, string, string];
  if (version !== ENVELOPE_VERSION) {
    throw new Error(`Unsupported encrypted secret version: ${version}`);
  }

  const iv = decodeBase64Strict(ivB64);
  if (iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new Error('Invalid AES-GCM IV length');
  }
  const ciphertext = decodeBase64Strict(ctB64);
  if (ciphertext.byteLength < AES_GCM_TAG_BYTES) {
    throw new Error('Invalid AES-GCM ciphertext length');
  }

  const plaintextBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData,
      tagLength: AES_GCM_TAG_BYTES * 8,
    },
    key,
    ciphertext,
  );

  return textDecoder.decode(plaintextBuf);
}

export function maskSecret(plaintext: string): string {
  const chars = Array.from(plaintext);
  if (chars.length === 0) {
    return '';
  }
  if (chars.length <= 8) {
    return '****';
  }
  if (chars.length <= 12) {
    return `${chars.slice(0, 2).join('')}****${chars.slice(-2).join('')}`;
  }
  return `${chars.slice(0, 4).join('')}****${chars.slice(-4).join('')}`;
}
