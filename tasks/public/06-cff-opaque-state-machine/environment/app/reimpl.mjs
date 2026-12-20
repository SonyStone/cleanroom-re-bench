export function cffMac(msgBytes, seed) {
  return [seed >>> 0, (seed ^ 0xffffffff) >>> 0];
}
