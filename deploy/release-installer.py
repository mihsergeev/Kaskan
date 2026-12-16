#!/usr/bin/env python3
"""Release files for the verified collector install. Nothing is published.

The verified install does not trust the panel: kaskan-install.sh comes from
GitHub Releases with the signing keys of backend/app/collector/signing-keys.txt
built in, and takes only the manifest and binaries from the panel. This script
writes the files for the owner to attach to the release by hand:

  kaskan-install.sh   the installer with the release keys and a minimum version
  kaskan-install.ps1  the same for Windows Server (UTF-8 with BOM: Windows
                      PowerShell 5.1 reads a file without BOM as ANSI)
  SHA256SUMS          their SHA-256, for `sha256sum -c SHA256SUMS`
  SHA256SUMS.sig      ed25519 signature of SHA256SUMS (with --sign), base64
  release-notes.md    the text to paste into the release notes

Usage (from the repository root):

  python deploy/release-installer.py --out DIR [--version 0.12.0] [--min-version 0.12.0] [--sign]

--sign reads the private signing key (raw 32 bytes in base64, the form kept in
the offline key store) as one line from stdin and keeps it in memory only. The
key must belong to one of the release keys. Without --sign no signature is made.
"""

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.collector import dist  # noqa: E402 - backend/ is on sys.path only now

WINDOWS_RELEASE_INSTALLER = "kaskan-install.ps1"


def panel_version() -> str:
    text = (ROOT / "backend/app/config.py").read_text("utf-8")
    return re.search(r'^VERSION = "([^"]+)"', text, re.M).group(1)


def read_private_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    line = sys.stdin.readline().strip()
    try:
        raw = base64.b64decode(line, validate=True)
    except ValueError:
        sys.exit("--sign: expected the private key as base64 on stdin")
    if len(raw) != 32:
        sys.exit("--sign: expected 32 bytes of an ed25519 private key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="output directory (must be empty or missing)")
    ap.add_argument("--version", default=panel_version(), help="release version, default: backend VERSION")
    ap.add_argument("--min-version", default="", help="refuse collector builds below this, default: --version")
    ap.add_argument("--sign", action="store_true", help="sign SHA256SUMS with the key from stdin")
    args = ap.parse_args()

    keys = list(dist.release_keys())
    if not keys:
        sys.exit("backend/app/collector/signing-keys.txt has no keys: add the public signing key first")
    min_version = args.min_version or args.version
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)

    installer = dist.render_installer(keys, (), min_version, f"Kaskan installer v{args.version} (release)")
    data = installer.encode("utf-8")
    (out / dist.INSTALLER).write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    win_installer = dist.render_installer(keys, (), min_version, f"Kaskan installer v{args.version} (release)",
                                          dist.WINDOWS_INSTALLER)
    win_data = win_installer.encode("utf-8-sig")
    (out / WINDOWS_RELEASE_INSTALLER).write_bytes(win_data)
    win_digest = hashlib.sha256(win_data).hexdigest()
    sums = f"{digest}  {dist.INSTALLER}\n{win_digest}  {WINDOWS_RELEASE_INSTALLER}\n".encode()
    (out / "SHA256SUMS").write_bytes(sums)

    fps = [dist.fingerprint(dist.decode_pubkey(k)) for k in keys]
    if args.sign:
        from cryptography.hazmat.primitives import serialization

        key = read_private_key()
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if base64.b64encode(pub).decode() not in keys:
            sys.exit("--sign: this private key is not one of the release keys")
        sig = key.sign(sums)
        key.public_key().verify(sig, sums)
        (out / "SHA256SUMS.sig").write_bytes(base64.b64encode(sig) + b"\n")
        del key

    # the fingerprints must be the ones published in SECURITY.md
    security = (ROOT / "SECURITY.md").read_text("utf-8")
    missing = [fp for fp in fps if fp not in security]

    base = dist.release_download(args.version)
    notes = "\n".join([
        "### Collector installer",
        "",
        "Install a collector without trusting the panel with root on the server:",
        "",
        "```sh",
        f"curl -fsSL --proto =https -O {base}/{dist.INSTALLER} -O {base}/SHA256SUMS",
        f"grep ' {dist.INSTALLER}$' SHA256SUMS > {dist.INSTALLER}.sha256 && sha256sum -c {dist.INSTALLER}.sha256",
        f"printf '%s\\n' TOKEN | sudo sh {dist.INSTALLER} agent --panel https://PANEL",
        "```",
        "",
        f"`{dist.INSTALLER}` SHA-256: `{digest}`",
        "",
        "Windows Server (PowerShell as Administrator):",
        "",
        "```powershell",
        "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072",
        f"Invoke-WebRequest -UseBasicParsing {base}/{WINDOWS_RELEASE_INSTALLER} -OutFile {WINDOWS_RELEASE_INSTALLER}",
        f"(Get-FileHash {WINDOWS_RELEASE_INSTALLER} -Algorithm SHA256).Hash  # must be {win_digest.upper()}",
        f"powershell -NoProfile -ExecutionPolicy Bypass -File .\\{WINDOWS_RELEASE_INSTALLER} "
        "-Panel https://PANEL   # asks for the token",
        "```",
        "",
        f"`{WINDOWS_RELEASE_INSTALLER}` SHA-256: `{win_digest}`",
        "",
        "Collector signing keys built into the installer (compare with SECURITY.md):",
        "",
        *[f"- `{fp}`" for fp in fps],
        "",
        f"The installer refuses collector builds older than {min_version} and older than the one already "
        "installed (unless `--allow-downgrade`, `-AllowDowngrade` on Windows).",
        "",
    ])
    (out / "release-notes.md").write_text(notes, "utf-8")

    print(f"written to {out}:")
    for p in sorted(out.iterdir()):
        print(f"  {p.name:18} {p.stat().st_size} bytes")
    print(f"{dist.INSTALLER} sha256 {digest}")
    print(f"{WINDOWS_RELEASE_INSTALLER} sha256 {win_digest}")
    print("keys:", ", ".join(fps))
    if not args.sign:
        print("not signed: run again with --sign to add SHA256SUMS.sig")
    if missing:
        print("WARNING: SECURITY.md does not list", ", ".join(missing))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
