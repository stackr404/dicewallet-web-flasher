import { ESPLoader, Transport } from "./vendor/esptool-js-0.7.1.js";
import { verifyRelease, md5, hex, RELEASE_KEY_DIGEST } from "./verify.js";
import { makePlan } from "./plan.js";

// ESP32 eFuse read registers (base 0x3FF5A000).
const EFUSE_BLK0_RDATA6 = 0x3ff5a018; // ABS_DONE_0 = bit 4 (Secure Boot V1), ABS_DONE_1 = bit 5 (V2)
const EFUSE_BLK2_RDATA0 = 0x3ff5a058; // BLOCK2: Secure Boot V2 key digest, 8 words

const $ = (id) => document.getElementById(id);
const state = { entry: null, release: null, variant: null, transport: null, loader: null, board: null, busy: false };

// ---------- log ----------
const logEl = $("log");
const terminal = {
  clean() { logEl.textContent = ""; },
  writeLine(s) { this.write(s + "\n"); },
  write(s) { logEl.textContent += s; logEl.scrollTop = logEl.scrollHeight; },
};
const log = (s) => terminal.writeLine(s);

function note(kind, html) {
  return `<div class="note ${kind}">${html}</div>`;
}
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const enableStep = (id, on) => $(id).setAttribute("aria-disabled", on ? "false" : "true");

// ---------- 1. verify the release ----------
async function loadRelease() {
  const checks = $("checks");
  const item = (cls, html) => `<li class="${cls}">${html}</li>`;
  try {
    const manifest = await (await fetch("firmware/manifest.json", { cache: "no-store" })).json();
    const entry = manifest.versions[0];
    state.entry = entry;
    checks.innerHTML = item("wait", `Checking DiceWallet ${esc(entry.version)}…`);
    const fetchBytes = async (name) => {
      const r = await fetch(entry.path + name, { cache: "no-store" });
      if (!r.ok) throw new Error(`could not download ${name} (HTTP ${r.status})`);
      return new Uint8Array(await r.arrayBuffer());
    };
    const rel = await verifyRelease(entry, fetchBytes);
    state.release = rel;
    const count = rel.secure.length + 2;
    checks.innerHTML = [
      item("ok", `DiceWallet <strong>${esc(rel.version)}</strong>, released ${esc(entry.released)}
        (<a href="${esc(entry.notes)}" rel="noopener">release notes</a>)`),
      item("ok", "<code>SHA256SUMS</code> is signed by the DiceWallet release key"),
      item("ok", `All ${count} firmware files match the signed checksums`),
      item("ok", "Signed images carry valid Secure Boot signatures from the release key"),
    ].join("");
    enableStep("step-choose", true);
  } catch (err) {
    checks.innerHTML = item("bad", `<strong>Firmware check failed:</strong> ${esc(err.message)}`) +
      item("bad", "Nothing can be installed from this page until the files verify. Reload to try again.");
    console.error(err);
  }
  updatePlan();
}

// ---------- 2. choose ----------
document.querySelectorAll('input[name="variant"]').forEach((r) =>
  r.addEventListener("change", () => {
    if (!state.release) { r.checked = false; return; }
    state.variant = r.value;
    $("secure-warning").hidden = r.value !== "secure";
    updatePlan();
  }));
$("confirm-text").addEventListener("input", updatePlan);

// ---------- 3. connect ----------
async function readBlock2(loader) {
  const bytes = new Uint8Array(32);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, await loader.readReg(EFUSE_BLK2_RDATA0 + 4 * i), true);
  return bytes;
}

function keyStatus(block2) {
  const h = hex(block2);
  if (/^0+$/.test(h)) return "empty";
  // Compare in both byte orders, so the check doesn't depend on how the
  // eFuse words are laid out.
  if (h === RELEASE_KEY_DIGEST || hex(Uint8Array.from(block2).reverse()) === RELEASE_KEY_DIGEST) return "dicewallet";
  return "other";
}

async function connect() {
  if (state.busy) return;
  let port;
  try {
    port = await navigator.serial.requestPort();
  } catch {
    return; // chooser closed
  }
  setBusy(true);
  $("board-note").innerHTML = "";
  terminal.clean();
  try {
    const transport = new Transport(port, false);
    const loader = new ESPLoader({
      transport, baudrate: Number($("baud").value), romBaudrate: 115200, terminal,
    });
    state.transport = transport;
    state.loader = loader;
    const description = await loader.main();
    const chip = loader.chip.CHIP_NAME;
    if (chip !== "ESP32") throw new Error(`This is an ${chip}. DiceWallet needs a classic ESP32 (CYD board).`);
    const revision = await loader.chip.getChipRevision(loader);
    const mac = await loader.chip.readMac(loader);
    const efuse6 = await loader.readReg(EFUSE_BLK0_RDATA6);
    const flash = (await loader.detectFlashSize()) || "unknown";
    const board = {
      description, revision, mac, flash,
      flashMB: parseInt(flash, 10) || 0,
      secureBootV1: Boolean(efuse6 & (1 << 4)),
      secureBoot: Boolean(efuse6 & (1 << 5)),
    };
    board.key = board.secureBoot ? keyStatus(await readBlock2(loader)) : "empty";
    state.board = board;
    renderBoard();
    $("connect").hidden = true;
    $("disconnect").hidden = false;
  } catch (err) {
    log(String(err));
    $("board-note").innerHTML = note("bad", `<strong>Couldn't connect:</strong> ${esc(err.message || err)}<br>
      See “Board not found or won't connect?” below.`);
    $("connect-help").open = true;
    await disconnect();
  } finally {
    setBusy(false);
  }
}

async function disconnect() {
  try { await state.transport?.disconnect(); } catch { /* already closed */ }
  state.transport = null;
  state.loader = null;
  state.board = null;
  $("board").hidden = true;
  $("connect").hidden = false;
  $("disconnect").hidden = true;
  updatePlan();
}

function renderBoard() {
  const b = state.board;
  const sb = b.secureBootV1 ? "Secure Boot V1 (not supported)"
    : !b.secureBoot ? "Off"
    : b.key === "dicewallet" ? "On, DiceWallet release key"
    : b.key === "other" ? "On, a <strong>different</strong> key"
    : "On, key digest unreadable";
  const rows = [
    ["Chip", esc(b.description)],
    ["Flash", esc(b.flash)],
    ["MAC", `<span class="mono">${esc(b.mac)}</span>`],
    ["Secure Boot", sb],
  ];
  $("board").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");
  $("board").hidden = false;
  updatePlan();
}

// ---------- 4. plan + install ----------
function plan() {
  return makePlan(state, $("confirm-text").value);
}

function updatePlan() {
  enableStep("step-connect", Boolean(state.release));
  $("connect").disabled = state.busy || !state.release || !("serial" in navigator);
  const p = plan();
  enableStep("step-flash", !p.blocked);
  $("flash-plan").innerHTML = p.blocked || p.text;
  $("flash-plan").className = p.blocked ? "muted" : "";
  $("flash").disabled = state.busy || Boolean(p.blocked);
}

function setBusy(on) {
  state.busy = on;
  document.querySelectorAll('input[name="variant"], #confirm-text, #baud, #disconnect').forEach((el) => { el.disabled = on; });
  updatePlan();
}

window.addEventListener("beforeunload", (e) => { if (state.busy) { e.preventDefault(); e.returnValue = ""; } });

async function install() {
  const p = plan();
  if (p.blocked || state.busy) return;
  setBusy(true);
  $("result").innerHTML = "";
  const files = p.files.map((f) => ({ data: f.data, address: f.offset }));
  const total = files.reduce((n, f) => n + f.data.length, 0);
  const done = files.map(() => 0);
  const bar = $("progress");
  bar.hidden = false;
  bar.value = 0;
  try {
    await state.loader.writeFlash({
      fileArray: files,
      flashMode: "keep", flashFreq: "keep", flashSize: "keep", // write the files exactly as released
      eraseAll: false,
      compress: true,
      calculateMD5Hash: md5, // esptool-js compares this with the chip's MD5 of what it wrote
      reportProgress: (i, written, size) => {
        done[i] = (written / size) * files[i].data.length;
        const pct = (100 * done.reduce((a, b) => a + b, 0)) / total;
        bar.value = pct;
        $("progress-text").textContent = `Writing file ${i + 1} of ${files.length}… ${pct.toFixed(0)}%`;
      },
    });
    bar.value = 100;
    $("progress-text").textContent = "Written and verified.";
    await state.loader.after("hard_reset");
    await disconnect();
    const rel = state.release;
    const secure = state.variant === "secure";
    const aboutHash = secure ? rel.secureAboutHash : rel.unsignedAboutHash;
    $("result").innerHTML = note("ok", `<strong>DiceWallet ${esc(rel.version)} is installed.</strong>
      The board is restarting.`) +
      (p.firstSecure ? note("warn", `<strong>Keep the board powered until the DiceWallet main menu appears.</strong>
        This first start takes a few seconds longer while it burns the key digest and turns on Secure Boot.`) : "") +
      `<p>Then open <strong>Settings → About</strong> and check:</p>
      <ul class="checks">
        <li class="ok">Firmware hash <span class="mono hash">${esc(aboutHash)}</span></li>
        <li class="ok">${secure ? "<strong>Secure Boot On</strong>" : "Secure Boot Off: unverified (expected for the unsigned version)"}</li>
      </ul>
      ${secure ? "<p class=\"muted\">If it shows Secure Boot Off, the board is not protected; don't use it as a wallet.</p>" : ""}`;
  } catch (err) {
    log(String(err));
    $("result").innerHTML = note("bad", `<strong>Install failed:</strong> ${esc(err.message || err)}<br>
      Keep the board plugged in, reconnect and install again, at a lower speed if this keeps happening.
      The board won't start DiceWallet until an install completes.`);
    await disconnect();
  } finally {
    setBusy(false);
  }
}

$("connect").addEventListener("click", connect);
$("disconnect").addEventListener("click", disconnect);
$("flash").addEventListener("click", install);
navigator.serial?.addEventListener("disconnect", (e) => {
  if (state.transport && e.target === state.transport.device && !state.busy) disconnect();
});

// ---------- start ----------
if (!("serial" in navigator) || !window.isSecureContext) {
  $("unsupported").hidden = false;
}
loadRelease();
