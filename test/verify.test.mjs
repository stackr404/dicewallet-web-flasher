// node test/verify.test.mjs  (from the project root)
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import * as v from "../verify.js";

const manifest = JSON.parse(await readFile("firmware/manifest.json", "utf8"));
const entry = manifest.versions[0];
const fromDisk = (overrides = {}) => async (name) =>
  overrides[name] ?? new Uint8Array(await readFile(entry.path + name));
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log("ok  " + name); };

await test("md5 matches node", () => {
  for (const n of [0, 1, 55, 56, 63, 64, 65, 1000, 100000]) {
    const b = new Uint8Array(n).map((_, i) => (i * 31 + 7) & 255);
    assert.equal(v.md5(b), createHash("md5").update(b).digest("hex"));
  }
});

await test("pinned key matches the release key file", async () => {
  // The release ships the same key; the pinned copy in verify.js must match it.
  const pem = await readFile(entry.path + "dicewallet-secure-boot.pub.pem", "utf8");
  assert.equal(pem, v.RELEASE_KEY_PEM);
  assert.equal(createHash("sha256").update(v.RELEASE_KEY_PEM).digest("hex"),
    "79c0f81466f6b9ad0268db99330680b99ec2ee0e9598da69c358fe1f0d5bfb86");
});

let good;
await test("real v0.2.0 release verifies", async () => {
  good = await v.verifyRelease(entry, fromDisk());
  assert.equal(good.secureAboutHash, "1edfb60c162736859d08ded9b6f5e7658544ca04391c41f9764966aab086cebf");
  assert.equal(good.unsignedAboutHash, "24f02efc010063436416eec733419f02f666fcdf321fe37a39199c33cfdf6fbf");
  assert.deepEqual(good.secure.map((p) => p.offset), [0x1000, 0xd000, 0x20000]);
});

const rejects = async (name, overrides, pattern) =>
  test(name, () => assert.rejects(v.verifyRelease(entry, fromDisk(overrides)), pattern));

const sums = new Uint8Array(await readFile(entry.path + "SHA256SUMS"));
const flip = (b, i) => { const c = Uint8Array.from(b); c[i] ^= 1; return c; };
await rejects("tampered SHA256SUMS is rejected", { SHA256SUMS: flip(sums, 3) }, /not signed/);
await rejects("tampered signature is rejected",
  { "SHA256SUMS.sig": flip(new Uint8Array(await readFile(entry.path + "SHA256SUMS.sig")), 10) }, /not signed/);
const app = new Uint8Array(await readFile(entry.path + "dicewallet-0.2.0-secure-app.bin"));
await rejects("tampered signed app is rejected", { "dicewallet-0.2.0-secure-app.bin": flip(app, 5000) }, /does not match/);
const full = new Uint8Array(await readFile(entry.path + "dicewallet-0.2.0-unsigned-full.bin"));
await rejects("tampered unsigned image is rejected", { "dicewallet-0.2.0-unsigned-full.bin": flip(full, 0x20000) }, /does not match/);

await test("Secure Boot check catches a bad image signature directly", async () => {
  assert.equal((await v.verifySecureBootImage(app)).ok, true);
  const badSig = flip(app, app.length - 4096 + 900);   // inside RSA signature
  const r1 = await v.verifySecureBootImage(badSig);
  assert.equal(r1.ok, false);
  const badBody = flip(app, 100);
  assert.match((await v.verifySecureBootImage(badBody)).reason, /digest/);
});

await test("Secure Boot check rejects a different key", async () => {
  const { generateKeyPairSync, sign, constants } = await import("node:crypto");
  // Build a correctly formed block signed by another key.
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 3072, publicExponent: 65537 });
  const body = app.subarray(0, app.length - 4096);
  const blk = new Uint8Array(4096).fill(0xff);
  blk.set([0xe7, 0x02, 0, 0]);
  blk.set(createHash("sha256").update(body).digest(), 4);
  const n = Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url");
  blk.set(Uint8Array.from(n).reverse(), 36);
  new DataView(blk.buffer).setUint32(420, 65537, true);
  const s = sign("sha256", body, { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  blk.set(Uint8Array.from(s).reverse(), 812);
  const { crc32 } = await import("node:zlib");
  new DataView(blk.buffer).setUint32(1196, crc32(blk.subarray(0, 1196)) >>> 0, true);
  const other = new Uint8Array(app.length); other.set(body); other.set(blk, body.length);
  assert.match((await v.verifySecureBootImage(other)).reason, /different key/);
});

console.log(`\n${passed} tests passed`);
