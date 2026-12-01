import { createPublicKey, createPrivateKey, type KeyObject } from 'node:crypto';
import { CryptoError } from '../errors.js';
import { jcs } from './jcs.js';
import { base64urlEncode, sha256 } from './hash.js';

/**
 * JWK handling for EC P-256 (device keys) and Ed25519 (policy bundles,
 * device key directory, checkpoints).
 */

export interface EcP256Jwk {
  kty: 'EC';
  crv: 'P-256';
  x: string; // base64url, no padding
  y: string; // base64url, no padding
  d?: string; // private scalar, base64url (never leave the device)
}

export interface Ed25519Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string; // 32 bytes base64url
  d?: string; // 32 bytes base64url
}

export interface JwkThumbprintJwk {
  kty: string;
  crv: string;
  x: string;
  /** Required for EC thumbprints (RFC 7638). */
  y?: string | undefined;
}

/**
 * RFC 7638 thumbprint: base64url(SHA-256 of the canonical JSON of the
 * required members, lexicographically ordered by member name, no
 * padding). For EC P-256 the members are crv, kty, x, y. The result is
 * validated in CI against the RFC 7638 section 3.1 example.
 */
export function jwkThumbprint(jwk: JwkThumbprintJwk): string {
  if (jwk.kty === 'EC' && jwk.y === undefined) {
    throw new CryptoError('BAD_JWK', 'EC thumbprint requires y');
  }
  const canonical = jcs({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    ...(jwk.kty === 'EC' ? { y: jwk.y } : {})
  });
  return base64urlEncode(sha256(canonical));
}

/** Convert a public EC P-256 JWK to a Node KeyObject. */
export function publicJwkToKeyObject(jwk: EcP256Jwk): KeyObject {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new CryptoError('BAD_JWK', 'expected an EC P-256 public JWK');
  }
  try {
    return createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
  } catch (err) {
    throw new CryptoError('BAD_JWK', `invalid EC P-256 JWK: ${(err as Error).message}`);
  }
}

/** Convert a full EC P-256 JWK (with d) to a Node KeyObject. */
export function privateJwkToKeyObject(jwk: EcP256Jwk): KeyObject {
  if (typeof jwk.d !== 'string') {
    throw new CryptoError('BAD_JWK', 'private JWK is missing d');
  }
  try {
    return createPrivateKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d }, format: 'jwk' });
  } catch (err) {
    throw new CryptoError('BAD_JWK', `invalid EC P-256 private JWK: ${(err as Error).message}`);
  }
}

export function ed25519PublicKeyToKeyObject(jwk: Ed25519Jwk): KeyObject {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
    throw new CryptoError('BAD_JWK', 'expected an Ed25519 OKP JWK');
  }
  try {
    return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  } catch (err) {
    throw new CryptoError('BAD_JWK', `invalid Ed25519 JWK: ${(err as Error).message}`);
  }
}

export function ed25519PrivateKeyToKeyObject(jwk: Ed25519Jwk): KeyObject {
  if (typeof jwk.d !== 'string') {
    throw new CryptoError('BAD_JWK', 'Ed25519 private JWK is missing d');
  }
  try {
    return createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x, d: jwk.d }, format: 'jwk' });
  } catch (err) {
    throw new CryptoError('BAD_JWK', `invalid Ed25519 private JWK: ${(err as Error).message}`);
  }
}

/** Export a KeyObject as a JWK (for key generation and test fixtures). */
export function keyObjectToJwk(keyObject: KeyObject, includePrivate: boolean): Record<string, string> {
  const jwk = keyObject.export({ format: 'jwk' }) as Record<string, string>;
  if (!includePrivate) delete jwk.d;
  return jwk;
}
