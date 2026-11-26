// Release verification for the DiceWallet web flasher.
// Runs in the browser and in Node (tests). Uses only WebCrypto.

// DiceWallet release public key (RSA-3072). Same key as
// secure/dicewallet-secure-boot.pub.pem in stackr404/DiceWallet.
// SHA-256 of the PEM file: 79c0f81466f6b9ad0268db99330680b99ec2ee0e9598da69c358fe1f0d5bfb86
export const RELEASE_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEApd+85XqCPHlN0+355GZW
4a8TkBQ7zDWbImZXfPMo1wuMxjy9qvaINwbJlgt/Bh/I6dhs8vJ3e1fGHrL4lFvh
Q2/oGj3ixWmI0VgY+zGdwyuutmZi9XmFtsFvgUSf1TAq3C0wLQWvxHMNWRCWr3hF
qulWFdxARnGno6ewDnA0GI3Vo4ThYj4M+HoeS5KYwXhi1FY7YRGlksrLQzKNzsPi
QN/MtyQpwILcnCejTV1PjJklC2StoDnpKPCjYfzhrj+kHcUxIDb2EPpp7LO+ASFy
lWeab9QG+er6rczRYTQyZY0hVBKHxJAkgIW1tzjjJAwoDNpfCFtTPWSR0R857yFO
mYg5uG4KZbkqRO83t9uqUb3wBx+UkXqoGtXaiEZGIwh/8HKPTU6dqn/9dO2Ffm1B
p0BeMuTIshnH1rO88jZpa4HdD8dEDSyX/0tenASiX25ZPxaoDp1RZcWr5l28UWbV
/TSgljqDRiCiOZvbvpAu3zBwtAMazqbihYKh18UxTNJlAgMBAAE=
-----END PUBLIC KEY-----
`;

// SHA-256 of the 776-byte key part of a Secure Boot v2 signature block.
// This is what the ESP32 burns into eFuse BLOCK2 on first boot.
export const RELEASE_KEY_DIGEST =
  "410aa203e32b846927fd7dc147d658650f1e32c1229f084ffc2efa46d3b1691c";

const subtle = globalThis.crypto.subtle;

export const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

function pemToDer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b64 + "===".slice((b64.length + 3) % 4)), (c) => c.charCodeAt(0));
}

function bytesToB64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Modulus of the pinned key, big-endian, without leading zero bytes.
async function pinnedModulus() {
  const key = await subtle.importKey(
    "spki", pemToDer(RELEASE_KEY_PEM),
    { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]);
  const jwk = await subtle.exportKey("jwk", key);
  return b64urlToBytes(jwk.n);
}

// ---- SHA256SUMS + SHA256SUMS.sig (openssl dgst -sha256 -sign, PKCS#1 v1.5) ----

export async function verifySumsSignature(sumsBytes, sigBytes) {
  const key = await subtle.importKey(
    "spki", pemToDer(RELEASE_KEY_PEM),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  return subtle.verify("RSASSA-PKCS1-v1_5", key, sigBytes, sumsBytes);
}

// "hash  filename" lines -> Map(filename -> hash)
export function parseSums(text) {
  const map = new Map();
  for (const line of text.split("\n")) {
    const m = line.match(/^([0-9a-f]{64}) [ *]?(\S+)$/);
    if (m) map.set(m[2], m[1]);
  }
  return map;
}

// ---- Secure Boot v2 signature block (what the ESP32 bootloader checks) ----

const crcTable = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (const b of bytes) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const reversed = (bytes) => Uint8Array.from(bytes).reverse();

function stripLeadingZeros(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return bytes.subarray(i);
}

// Returns { ok, reason } for a file signed by `espsecure sign-data --version 2`.
export async function verifySecureBootImage(file) {
  if (file.length < 8192 || file.length % 4096 !== 0)
    return { ok: false, reason: "not a signed image (size)" };
  const body = file.subarray(0, file.length - 4096);
  const blk = file.subarray(file.length - 4096);
  if (blk[0] !== 0xe7 || blk[1] !== 0x02)
    return { ok: false, reason: "no Secure Boot v2 signature block" };
  const view = new DataView(blk.buffer, blk.byteOffset, blk.byteLength);
  if (view.getUint32(1196, true) !== crc32(blk.subarray(0, 1196)))
    return { ok: false, reason: "signature block checksum mismatch" };
  if (!equalBytes(blk.subarray(4, 36), await sha256(body)))
    return { ok: false, reason: "image digest mismatch" };

  const n = stripLeadingZeros(reversed(blk.subarray(36, 420)));
  if (!equalBytes(n, stripLeadingZeros(await pinnedModulus())))
    return { ok: false, reason: "signed with a different key" };
  if (hex(await sha256(blk.subarray(36, 812))) !== RELEASE_KEY_DIGEST)
    return { ok: false, reason: "key digest mismatch" };

  const e = view.getUint32(420, true);
  const key = await subtle.importKey(
    "jwk",
    { kty: "RSA", n: bytesToB64url(n), e: bytesToB64url(stripLeadingZeros(
        Uint8Array.of(e >>> 24, (e >>> 16) & 255, (e >>> 8) & 255, e & 255))), alg: "PS256", ext: true },
    { name: "RSA-PSS", hash: "SHA-256" }, false, ["verify"]);
  // The bootloader verifies RSA-PSS (salt 32) over SHA-256(body); WebCrypto
  // hashes the message itself, so pass the body.
  const sig = reversed(blk.subarray(812, 1196));
  const ok = await subtle.verify({ name: "RSA-PSS", saltLength: 32 }, key, sig, body);
  return ok ? { ok: true } : { ok: false, reason: "RSA signature invalid" };
}

// ---- About-screen hash (SHA-256 appended to an ESP32 app image) ----

function imageLength(img) {
  // 8-byte common header + 16-byte extended header, then segments.
  if (img[0] !== 0xe9) throw new Error("not an ESP32 app image");
  let off = 24;
  const view = new DataView(img.buffer, img.byteOffset, img.byteLength);
  for (let i = 0; i < img[1]; i++) off += 8 + view.getUint32(off + 4, true);
  off = (off + 16) & ~15; // checksum byte, padded to 16
  if (img[23] !== 1) throw new Error("app image has no appended SHA-256");
  return off + 32;
}

export async function aboutHash(app) {
  const len = imageLength(app);
  const trailer = app.subarray(len - 32, len);
  if (!equalBytes(trailer, await sha256(app.subarray(0, len - 32))))
    throw new Error("app image hash does not match its contents");
  return hex(trailer);
}

// ---- MD5 (esptool-js uses it to verify what was written to flash) ----

export function md5(bytes) {
  const K = new Uint32Array(64), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0;
  const len = bytes.length, padded = new Uint8Array(((len + 72) >>> 6) << 6);
  padded.set(bytes);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, (len * 8) >>> 0, true);
  dv.setUint32(padded.length - 4, Math.floor(len / 0x20000000), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true);
    let a = a0, b = b0, c = c0, d = d0;
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
      else { f = c ^ (b | ~d); g = (7 * i) & 15; }
      const s = S[(i >>> 4) * 4 + (i & 3)];
      const x = (a + f + K[i] + M[g]) >>> 0;
      a = d; d = c; c = b;
      b = (b + ((x << s) | (x >>> (32 - s)))) >>> 0;
    }
    a0 = (a0 + a) >>> 0; b0 = (b0 + b) >>> 0; c0 = (c0 + c) >>> 0; d0 = (d0 + d) >>> 0;
  }
  const out = new Uint8Array(16), ov = new DataView(out.buffer);
  [a0, b0, c0, d0].forEach((w, i) => ov.setUint32(i * 4, w, true));
  return hex(out);
}

// ---- Whole release ----

// fetchBytes(name) -> Promise<Uint8Array>. Returns everything the page needs
// for one version, or throws with a reason a person can act on.
export async function verifyRelease(entry, fetchBytes) {
  const sums = await fetchBytes("SHA256SUMS");
  const sig = await fetchBytes("SHA256SUMS.sig");
  if (!(await verifySumsSignature(sums, sig)))
    throw new Error("SHA256SUMS is not signed by the DiceWallet release key");
  const list = parseSums(new TextDecoder().decode(sums));

  const load = async (name) => {
    const expected = list.get(name);
    if (!expected) throw new Error(`${name} is not in the signed SHA256SUMS`);
    const data = await fetchBytes(name);
    if (hex(await sha256(data)) !== expected)
      throw new Error(`${name} does not match the signed SHA256SUMS`);
    return data;
  };

  const result = { version: entry.version };
  // Signed: three images, each with a Secure Boot signature from the release key.
  result.secure = [];
  for (const part of entry.secure.files) {
    const data = await load(part.file);
    const check = await verifySecureBootImage(data);
    if (!check.ok) throw new Error(`${part.file}: ${check.reason}`);
    result.secure.push({ ...part, data });
  }
  const secureApp = result.secure.find((p) => p.role === "app");
  result.secureAboutHash = await aboutHash(secureApp.data.subarray(0, secureApp.data.length - 4096));

  // Unsigned: merged image; its app must equal the listed unsigned app.
  const full = await load(entry.unsigned.full.file);
  const app = await load(entry.unsigned.app.file);
  const at = entry.unsigned.app.offset - entry.unsigned.full.offset;
  if (!equalBytes(full.subarray(at, at + app.length), app))
    throw new Error("unsigned full image does not contain the unsigned app");
  result.unsigned = { ...entry.unsigned.full, data: full };
  result.unsignedAboutHash = await aboutHash(app);
  return result;
}
