// node test/plan.test.mjs
import assert from "node:assert/strict";
import { makePlan } from "../plan.js";

const release = {
  unsigned: { file: "u-full.bin", offset: 0 },
  secure: [
    { role: "bootloader", file: "s-boot.bin", offset: 0x1000 },
    { role: "partitions", file: "s-part.bin", offset: 0xd000 },
    { role: "app", file: "s-app.bin", offset: 0x20000 },
  ],
};
const fresh = { revision: 3, flash: "4MB", flashMB: 4, secureBootV1: false, secureBoot: false, key: "empty" };
const board = (o) => ({ ...fresh, ...o });
const offsets = (p) => p.files.map((f) => f.offset);
let n = 0;
const t = (name, fn) => { fn(); n++; console.log("ok  " + name); };

t("nothing chosen or connected -> blocked", () => {
  assert.ok(makePlan({}, "").blocked);
  assert.ok(makePlan({ release }, "").blocked);
  assert.ok(makePlan({ release, variant: "unsigned" }, "").blocked);
});
t("unsigned on fresh board -> full image at 0x0", () => {
  assert.deepEqual(offsets(makePlan({ release, variant: "unsigned", board: fresh })), [0]);
});
t("unsigned on Secure Boot board -> blocked", () => {
  assert.match(makePlan({ release, variant: "unsigned", board: board({ secureBoot: true, key: "dicewallet" }) }).blocked, /Secure Boot/);
});
t("signed without PERMANENT -> blocked", () => {
  assert.match(makePlan({ release, variant: "secure", board: fresh }, "").blocked, /PERMANENT/);
  assert.ok(makePlan({ release, variant: "secure", board: fresh }, "perm").blocked);
});
t("signed with PERMANENT -> three files, first secure", () => {
  const p = makePlan({ release, variant: "secure", board: fresh }, " permanent ");
  assert.deepEqual(offsets(p), [0x1000, 0xd000, 0x20000]);
  assert.equal(p.firstSecure, true);
});
t("signed on chip revision < 3 -> blocked even with PERMANENT", () => {
  assert.match(makePlan({ release, variant: "secure", board: board({ revision: 1 }) }, "PERMANENT").blocked, /revision/);
});
t("signed on board already locked to DiceWallet key -> app only, no confirmation needed", () => {
  const p = makePlan({ release, variant: "secure", board: board({ secureBoot: true, key: "dicewallet" }) }, "");
  assert.deepEqual(offsets(p), [0x20000]);
  assert.equal(p.update, true);
  assert.ok(!p.firstSecure);
});
t("board locked to another key -> blocked for both versions", () => {
  for (const variant of ["secure", "unsigned"])
    assert.match(makePlan({ release, variant, board: board({ secureBoot: true, key: "other" }) }, "PERMANENT").blocked, /different/);
});
t("Secure Boot V1 board -> blocked", () => {
  assert.match(makePlan({ release, variant: "unsigned", board: board({ secureBootV1: true }) }).blocked, /V1/);
});
t("flash smaller than 4MB -> blocked", () => {
  assert.match(makePlan({ release, variant: "unsigned", board: board({ flash: "2MB", flashMB: 2 }) }).blocked, /4MB/);
});
console.log(`\n${n} tests passed`);
