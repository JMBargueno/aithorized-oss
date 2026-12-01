declare module 'json-canon' {
  /**
   * Reference JCS (RFC 8785) implementation used for cross-checking in
   * tests. Default export canonicalizes a parsed JSON value to its
   * canonical string form.
   */
  function jsonCanon(value: unknown): string;
  export default jsonCanon;
}
