/**
 * Error types for @aithorized/core.
 *
 * All errors are fail-closed: an error means the operation must NOT
 * proceed. Callers must treat any error from this package as a
 * rejection (see docs/05-threat-model.md section 5).
 */

export class CoreError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

/** RFC 8785 canonicalization failure (bad type, non-finite number, lone surrogate, depth). */
export class JcsError extends CoreError {
  constructor(message: string) {
    super('JCS_INVALID', message);
  }
}

/** Signature or key material failure (bad DER, malformed JWK, sign/verify error). */
export class CryptoError extends CoreError {
  constructor(code: 'BAD_DER' | 'BAD_JWK' | 'SIGN_FAILED' | 'VERIFY_FAILED', message: string) {
    super(code, message);
  }
}

/** Policy configuration failure (bad glob, bad regex, invalid ttl, non-strict merge). */
export class PolicyError extends CoreError {
  constructor(code: 'POLICY_INVALID' | 'MERGE_NOT_STRICT', message: string) {
    super(code, message);
  }
}

export type VerificationCode =
  | 'BAD_STATUS'
  | 'KEY_NOT_IN_DIRECTORY'
  | 'DIRECTORY_UNVERIFIED'
  | 'KEY_MISMATCH'
  | 'KEY_REVOKED'
  | 'INSUFFICIENT_KEY_CLASS'
  | 'FIELD_MISMATCH'
  | 'INVALID_SIGNATURE'
  | 'QUORUM_NOT_REACHED'
  | 'FINAL_PAYLOAD_HASH_MISMATCH'
  | 'EDIT_NOT_ALLOWED'
  | 'CONSTRAINT_VIOLATED';

/** Decision-bundle verification failure. The SDK must not execute the payload. */
export class VerificationError extends CoreError {
  constructor(code: VerificationCode, message: string) {
    super(code, message);
    this.name = 'VerificationError';
  }
}
