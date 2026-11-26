# DiceWallet Web Flasher

A single web page that installs [DiceWallet](https://github.com/stackr404/DiceWallet) on an ESP32-2432S028 "Cheap Yellow Display" (CYD) board from Chrome or Edge. No Python, no drivers beyond the USB-serial one, no command line.

**Use it:** https://stackr404.github.io/dicewallet-web-flasher/

## What it does

1. **Checks the firmware before anything is written.** The page holds the DiceWallet release public key. It checks that `SHA256SUMS` is signed by that key, that every firmware file matches it, and that each signed image carries a valid Secure Boot v2 signature from the same key: the check the ESP32 bootloader makes. If anything fails, nothing can be installed.
2. **Lets the user choose** the unsigned version (reversible) or the signed Secure Boot version (permanent; the user must type `PERMANENT`).
3. **Reads the board** over Web Serial: chip type and revision, flash size, and the Secure Boot eFuses. It refuses:
   - unsigned firmware on a board that already has Secure Boot (it would not start);
   - the signed version on chips older than revision v3.0;
   - boards locked to a different Secure Boot key, or using Secure Boot V1;
   - boards with less than 4 MB of flash.
4. **Writes the files exactly as released** (flash mode, frequency and size kept, so signatures stay valid), checks the MD5 of what was written, and resets the board. On a board already locked to the DiceWallet key, it replaces only the signed app.

Flashing uses Espressif's [esptool-js](https://github.com/espressif/esptool-js) 0.7.1, vendored in `vendor/` (Apache-2.0, see `vendor/esptool-js-LICENSE`). The page loads nothing from other sites, and a Content Security Policy restricts it to its own files.

### What the check proves, and what it doesn't

It catches damaged, swapped or tampered firmware files. It can't protect against this website itself being replaced, because the key is served by the same site. For the strongest guarantee, verify a downloaded release as the [DiceWallet README](https://github.com/stackr404/DiceWallet#installing-a-release) describes.

Release key SHA-256 (of `dicewallet-secure-boot.pub.pem`): `79c0f81466f6b9ad0268db99330680b99ec2ee0e9598da69c358fe1f0d5bfb86`

## Browser support

Web Serial works in desktop **Chrome** and **Edge** 89+ (also Opera and other Chromium browsers) on Windows, macOS, Linux and ChromeOS. It does not work in Firefox, Safari or on phones. The page must be served over HTTPS (or opened from `localhost`).

## Files

| Path | What |
|------|------|
| `index.html` | The page |
| `app.js` | UI and flashing |
| `plan.js` | Decides what may be written to a given board (tested) |
| `verify.js` | Release verification: signature, checksums, Secure Boot images, About-screen hash, MD5 |
| `firmware/manifest.json` | Versions and flash offsets; the first entry is installed |
| `firmware/v<version>/` | Release files, copied unchanged from the GitHub release |
| `vendor/esptool-js-0.7.1.js` | esptool-js bundle from npm (SHA-256 `d6a4b0b7c9b747a7370cfa976164a962f56332d5faa7c3b45cdb95a2a8b1d456`) |
| `tools/add_release.py` | Adds a new DiceWallet release |
| `test/` | Node tests for `verify.js` and `plan.js` |

## Hosting on GitHub Pages

The page is static. In this repository's **Settings → Pages**, set *Source* to *Deploy from a branch*, branch `main`, folder `/ (root)`. The `.nojekyll` file makes Pages serve the files as they are.

## Adding a new DiceWallet release

```bash
python3 tools/add_release.py --gh v0.3.0      # or: python3 tools/add_release.py ../DiceWallet/release/v0.3.0
node test/verify.test.mjs                     # update the expected hashes in the test first
node test/plan.test.mjs
git add firmware && git commit -m "Add DiceWallet 0.3.0" && git push
```

The script refuses a release signed with a different public key. If the partition layout changes in a release, check the offsets in `firmware/manifest.json` against its release notes.

## Tests

```bash
node test/verify.test.mjs   # real release files, plus tampered copies and a foreign-key signature
node test/plan.test.mjs     # every board/version combination
```

## License

MIT for this page. esptool-js is Apache-2.0.
