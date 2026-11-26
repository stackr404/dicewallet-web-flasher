#!/usr/bin/env python3
"""Add a DiceWallet release to the web flasher.

    python3 tools/add_release.py <folder>        # e.g. DiceWallet/release/v0.3.0
    python3 tools/add_release.py --gh v0.3.0     # download from the GitHub release

Copies the release files into firmware/v<version>/ and puts that version first
in firmware/manifest.json. Run `node test/verify.test.mjs` afterwards; the page
itself also refuses files that don't verify against the pinned release key.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "stackr404/DiceWallet"
NEEDED = ["SHA256SUMS", "SHA256SUMS.sig", "dicewallet-secure-boot.pub.pem"]


def fail(msg):
    sys.exit(f"add_release: {msg}")


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--gh":
        tmp = Path(tempfile.mkdtemp())
        subprocess.run(["gh", "release", "download", args[1], "--repo", REPO, "--dir", str(tmp)], check=True)
        src = tmp
    elif len(args) == 1:
        src = Path(args[0])
    else:
        fail(__doc__)

    apps = list(src.glob("dicewallet-*-secure-app.bin"))
    if len(apps) != 1:
        fail(f"expected one dicewallet-<version>-secure-app.bin in {src}")
    ver = re.match(r"dicewallet-(.+)-secure-app\.bin", apps[0].name).group(1)
    names = NEEDED + [f"dicewallet-{ver}-{p}.bin" for p in
                      ("secure-bootloader", "secure-partitions", "secure-app", "unsigned-full", "unsigned-app")]
    missing = [n for n in names if not (src / n).is_file()]
    if missing:
        fail("missing files: " + ", ".join(missing))

    # The key pinned in verify.js (RELEASE_KEY_PEM) must be the release's key.
    pinned = re.search(r"RELEASE_KEY_PEM = `([^`]+)`", (ROOT / "verify.js").read_text()).group(1)
    if (src / "dicewallet-secure-boot.pub.pem").read_text() != pinned:
        fail("this release uses a different public key than the one pinned in verify.js")

    dest = ROOT / "firmware" / f"v{ver}"
    dest.mkdir(parents=True, exist_ok=True)
    for n in names:
        shutil.copyfile(src / n, dest / n)

    manifest_path = ROOT / "firmware" / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    entry = {
        "version": ver,
        "path": f"firmware/v{ver}/",
        "released": subprocess.run(["date", "+%Y-%m-%d"], capture_output=True, text=True).stdout.strip(),
        "notes": f"https://github.com/{REPO}/releases/tag/v{ver}",
        "secure": {
            "minChipRevision": 3,
            "files": [
                {"role": "bootloader", "file": f"dicewallet-{ver}-secure-bootloader.bin", "offset": 0x1000},
                {"role": "partitions", "file": f"dicewallet-{ver}-secure-partitions.bin", "offset": 0xD000},
                {"role": "app", "file": f"dicewallet-{ver}-secure-app.bin", "offset": 0x20000},
            ],
        },
        "unsigned": {
            "full": {"file": f"dicewallet-{ver}-unsigned-full.bin", "offset": 0},
            "app": {"file": f"dicewallet-{ver}-unsigned-app.bin", "offset": 0x10000},
        },
    }
    manifest["versions"] = [entry] + [v for v in manifest["versions"] if v["version"] != ver]
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Added DiceWallet {ver} to {dest} and made it the version the page installs.")
    print("Check the offsets against the release notes if the partition layout changed.")


if __name__ == "__main__":
    main()
