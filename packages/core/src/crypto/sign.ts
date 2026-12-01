import { createSign, createVerify, sign, verify, type KeyObject } from 'node:crypto';
import { CryptoError } from '../errors.js';
import { jcs } from './jcs.js';
import { base64urlDecode } from './hash.js';
import { publicJwkToKeyObject, privateJwkToKeyObject, type EcP256Jwk } from './jwk.js';

/**
 * Domain-separated signing and verification (checklist C-04,
 * docs/03-api-contracts.md sections 1.3-1.4).
 *
 *   signatureInput = UTF8("AITHORIZED-DECISION-V1\n") || UTF8(JCS(decisionObject))
 *   signatureInput = UTF8("AITHORIZED-ACTION-V1\n")   || UTF8(JCS(actionObject))
 *   signature      = ECDSA_P256_SHA256(deviceKey, signatureInput)  // DER, base64url
 *
 * Verification (checklist C-05): strict DER parsing and low-S
 * normalization — a high-S input is canonicalized to its low-S twin
 * before verification, so both representations map to one canonical
 * signature (malleability resistance) while remaining interoperable
 * with OpenSSL-generated signatures.
 */

export const DECISION_DOMAIN = 'AITHORIZED-DECISION-V1';
export const ACTION_DOMAIN = 'AITHORIZED-ACTION-V1';
export const HTTP_DOMAIN = 'AITHORIZED-HTTP-V1';
export const WS_DOMAIN = 'AITHORIZED-WS-V1';
export const ENROLL_DOMAIN = 'AITHORIZED-ENROLL-V1';
export const REFRESH_DOMAIN = 'AITHORIZED-REFRESH-V1';

/** UTF8("AITHORIZED-DECISION-V1\n") + JCS(decisionObject). */
export function decisionSigningInput(decisionObject: unknown): string {
  return `${DECISION_DOMAIN}\n${jcs(decisionObject)}`;
}

/** UTF8("AITHORIZED-ACTION-V1\n") + JCS(actionObject). */
export function actionSigningInput(actionObject: unknown): string {
  return `${ACTION_DOMAIN}\n${jcs(actionObject)}`;
}

/** UTF8("AITHORIZED-ENROLL-V1\n") + challenge (docs/03 section 3.1). */
export function enrollSigningInput(challenge: string): string {
  return `${ENROLL_DOMAIN}\n${challenge}`;
}

/**
 * UTF8("AITHORIZED-REFRESH-V1\n") + deviceId + "\n" + refreshToken (docs/03 section 3.1). Proves that the
 * device refreshing its session holds one of its enrolled keys. Single-use, because the token rotates.
 */
export function refreshSigningInput(deviceId: string, refreshToken: string): string {
  return `${REFRESH_DOMAIN}\n${deviceId}\n${refreshToken}`;
}

/** UTF8("AITHORIZED-WS-V1\n") + challenge (docs/03 section 3.5). */
export function wsSigningInput(challenge: string): string {
  return `${WS_DOMAIN}\n${challenge}`;
}

/**
 * HTTP string-to-sign (docs/03 section 1.3): UTF-8, \n separators, no
 * trailing newline.
 */
export function httpSigningInput(parts: {
  method: string;
  path: string;
  timestamp: string;
  nonce: string;
  contentSha256: string;
}): string {
  return [HTTP_DOMAIN, parts.method, parts.path, parts.timestamp, parts.nonce, parts.contentSha256].join('\n');
}

/** P-256 order n (RFC 5639 A.2.1). */
const P256_N = BigInt(
  '0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'
);

/**
 * Strict DER parser for an ECDSA signature: SEQUENCE { INTEGER r, INTEGER s }.
 * Returns null on any deviation (wrong tags, long-form lengths, trailing
 * bytes, redundant sign-extension zeros, empty integers).
 */
export function parseEcdsaDer(sig: Uint8Array): { r: bigint; s: bigint } | null {
  if (sig.length < 8) return null;
  if (sig[0] !== 0x30) return null;
  if ((sig[1] ?? 0) & 0x80) return null; // long-form lengths not allowed here
  if (sig[1] !== sig.length - 2) return null; // sequence length covers the rest

  let pos = 2;
  const readInteger = (): Uint8Array | null => {
    if (sig[pos] !== 0x02) return null;
    pos += 1;
    const len = sig[pos];
    if (len === undefined) return null;
    pos += 1;
    if (len === 0 || (len & 0x80) !== 0) return null;
    if (pos + len > sig.length) return null;
    const bytes = sig.subarray(pos, pos + len);
    if (bytes.length > 1 && bytes[0] === 0x00 && (bytes[1] ?? 0) < 0x80) return null; // redundant zero
    pos += len;
    return bytes;
  };

  const toBigInt = (bytes: Uint8Array): bigint => {
    let v = BigInt(0);
    for (const b of bytes) v = (v << BigInt(8)) | BigInt(b);
    return v;
  };

  const rBytes = readInteger();
  if (!rBytes) return null;
  const sBytes = readInteger();
  if (!sBytes) return null;
  if (pos !== sig.length) return null;

  return { r: toBigInt(rBytes), s: toBigInt(sBytes) };
}

/**
 * Strict DER encoder: SEQUENCE { INTEGER r, INTEGER s } with minimal
 * encoding and sign-extension where required.
 */
export function encodeEcdsaDer(r: bigint, s: bigint): Uint8Array {
  const encode = (v: bigint): Uint8Array => {
    if (v <= BigInt(0)) throw new CryptoError('BAD_DER', 'signature components must be positive');
    let hex = v.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if ((bytes[0] ?? 0) & 0x80) return new Uint8Array([0x00, ...bytes]);
    return bytes;
  };
  const rBytes = encode(r);
  const sBytes = encode(s);
  const inner = 2 + rBytes.length + 2 + sBytes.length;
  const out = new Uint8Array(2 + inner);
  out[0] = 0x30;
  out[1] = inner;
  out[2] = 0x02;
  out[3] = rBytes.length;
  out.set(rBytes, 4);
  out[4 + rBytes.length] = 0x02;
  out[5 + rBytes.length] = sBytes.length;
  out.set(sBytes, 6 + rBytes.length);
  return out;
}

/**
 * Low-S normalization (checklist C-05). Parses the signature with the
 * strict DER parser, checks component ranges, and returns the
 * canonical low-S encoding: if s > n/2 the signature is re-encoded
 * with s' = n - s (the same signature, canonical form). Throws
 * CryptoError(BAD_DER) on any structural or range deviation.
 */
export function normalizeEcdsaLowS(sig: Uint8Array): Uint8Array {
  const parsed = parseEcdsaDer(sig);
  if (!parsed) throw new CryptoError('BAD_DER', 'signature is not a strict DER ECDSA signature');
  // r and s must lie in [1, n-1] (SEC 1 section 4.1.4): n itself is out of range.
  if (parsed.r <= BigInt(0) || parsed.r >= P256_N || parsed.s <= BigInt(0) || parsed.s >= P256_N) {
    throw new CryptoError('BAD_DER', 'signature components out of range');
  }
  if (parsed.s <= P256_N / BigInt(2)) return sig;
  return encodeEcdsaDer(parsed.r, P256_N - parsed.s);
}

/** Strict base64url (no padding); Node's decoder is lenient, so reject up front. */
function isBase64Url(input: string): boolean {
  return /^[A-Za-z0-9_-]*$/.test(input) && input.length % 4 !== 1;
}

function toPrivateKey(key: KeyObject | EcP256Jwk): KeyObject {
  if (typeof (key as EcP256Jwk).kty === 'string') return privateJwkToKeyObject(key as EcP256Jwk);
  return key as KeyObject;
}

function toPublicKey(key: KeyObject | EcP256Jwk): KeyObject {
  if (typeof (key as EcP256Jwk).kty === 'string') return publicJwkToKeyObject(key as EcP256Jwk);
  return key as KeyObject;
}

/**
 * ECDSA P-256 over SHA-256 of the UTF-8 signing input. Returns
 * base64url(DER) in the canonical low-S form (checklist C-05).
 */
export function signEcdsaP256(privateKey: KeyObject | EcP256Jwk, signingInput: string): string {
  try {
    const der = createSign('sha256').update(signingInput, 'utf8').sign(toPrivateKey(privateKey) as KeyObject);
    return Buffer.from(normalizeEcdsaLowS(new Uint8Array(der))).toString('base64url');
  } catch (err) {
    if (err instanceof CryptoError) throw err;
    throw new CryptoError('SIGN_FAILED', `signing failed: ${(err as Error).message}`);
  }
}

/**
 * Verify an ECDSA P-256 signature. Strict: rejects malformed DER and any
 * cryptographic mismatch. High-S inputs are normalized to their low-S
 * canonical form before verification (checklist C-05). Returns false
 * instead of throwing for a bad signature value; throws CryptoError for
 * malformed DER or key material.
 */
export function verifyEcdsaP256(publicKey: KeyObject | EcP256Jwk, signingInput: string, signatureB64url: string): boolean {
  if (!isBase64Url(signatureB64url)) return false;
  const sig = normalizeEcdsaLowS(base64urlDecode(signatureB64url)); // throws CryptoError(BAD_DER) on structural failure
  try {
    return createVerify('sha256')
      .update(signingInput, 'utf8')
      .verify(toPublicKey(publicKey) as KeyObject, Buffer.from(sig));
  } catch (err) {
    throw new CryptoError('VERIFY_FAILED', `verification error: ${(err as Error).message}`);
  }
}

/** Ed25519 signature over raw bytes. Returns base64url(64 bytes). */
export function signEd25519(privateKey: KeyObject, data: Uint8Array | string): string {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
  try {
    const signature = sign(null, buf, privateKey);
    return Buffer.from(signature).toString('base64url');
  } catch (err) {
    throw new CryptoError('SIGN_FAILED', `Ed25519 signing failed: ${(err as Error).message}`);
  }
}

/** Verify an Ed25519 signature. Returns false on mismatch or malformed input, throws on bad key material. */
export function verifyEd25519(publicKey: KeyObject, data: Uint8Array | string, signatureB64url: string): boolean {
  if (!isBase64Url(signatureB64url)) return false;
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
  try {
    const sig = base64urlDecode(signatureB64url);
    if (sig.length !== 64) return false;
    return verify(null, buf, publicKey, Buffer.from(sig));
  } catch (err) {
    throw new CryptoError('VERIFY_FAILED', `Ed25519 verification error: ${(err as Error).message}`);
  }
}
