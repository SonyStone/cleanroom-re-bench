export function cipherBlock(left, right, k0, k1) {
  return [(left ^ k0) >>> 0, (right ^ k1) >>> 0];
}
