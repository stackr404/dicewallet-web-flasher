// Decides what may be written to a board. Pure function, tested in test/plan.test.mjs.
// Returns { blocked: html } or { files, text, firstSecure?, update? }.
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

export function makePlan({ release, variant, board }, confirmText) {
  if (!release) return { blocked: "The firmware check must pass first." };
  if (!variant) return { blocked: "Choose a version (step 2)." };
  if (!board) return { blocked: "Connect a board (step 3)." };
  if (board.flashMB && board.flashMB < 4) return { blocked: `This board has ${board.flash} of flash; DiceWallet needs 4MB.` };
  if (board.secureBootV1) return { blocked: "This board uses the older Secure Boot V1. DiceWallet can't be installed on it." };
  if (board.secureBoot && board.key === "other")
    return { blocked: "This board is locked to a different Secure Boot key. It will only start firmware signed by that key, so DiceWallet can't run on it." };

  if (variant === "unsigned") {
    if (board.secureBoot)
      return { blocked: "This board has Secure Boot turned on, so it won't start unsigned firmware. Choose <strong>Signed</strong> instead." };
    const f = release.unsigned;
    return { files: [f], text: `Writes <code>${esc(f.file)}</code> at <code>0x0</code>. Nothing permanent changes.` };
  }

  // Signed
  if (board.revision < 3)
    return { blocked: `Secure Boot V2 needs ESP32 chip revision v3.0 or later; this chip is v${board.revision}.x. Use the unsigned version.` };
  if (board.secureBoot) {
    const app = release.secure.find((p) => p.role === "app");
    const unknown = board.key === "dicewallet" ? "" :
      " The key digest on this board could not be read, so if it was locked to another key the new firmware will not start.";
    return { files: [app], update: true,
      text: `Secure Boot is already on with the DiceWallet key, so only the signed app is replaced (<code>${esc(app.file)}</code> at <code>0x20000</code>).${unknown}` };
  }
  if (String(confirmText || "").trim().toUpperCase() !== "PERMANENT")
    return { blocked: "Type PERMANENT in step 2 to confirm you want Secure Boot on this board." };
  return { files: release.secure, firstSecure: true,
    text: "Writes the signed bootloader (<code>0x1000</code>), partition table (<code>0xD000</code>) and app (<code>0x20000</code>). " +
      "<strong>The board's first start then turns on Secure Boot permanently.</strong>" };
}
