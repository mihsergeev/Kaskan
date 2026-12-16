#!/usr/bin/env python3
"""Sign collector builds for release, on the owner's machine. Nothing is published.

The private signing key never reaches the panel or CI: run this where the key is
kept (offline key store), then copy the output directory to the panel's
KASKAN_COLLECTOR_DIST. The panel only serves the files; the installer and the
agent's self-update check the signature with the release keys built into them
(backend/app/collector/signing-keys.txt, collector/signing-keys.txt).

Input: a directory with the binaries built from this tree (the release keys are
embedded through go:embed), uncompressed or .gz:

  kaskan-agent-linux-amd64   kaskan-agent-linux-arm64
  kaskan-agent-windows-amd64.exe   (optional: the Windows Server agent)
  kaskan-agent-windows-amd64-legacy.exe   (optional: the Go 1.20 build for Server 2008 R2 SP1 - 2012 R2)

Output (--out, must be empty or missing):

  manifest.txt                 version, release date, minimum version, SHA-256 and size of each binary
  manifest.sig                 ed25519 signature of manifest.txt, base64
  kaskan-agent-linux-*.gz      the binaries, gzip without a timestamp
  signing.pub                  the public key (for KASKAN_COLLECTOR_PUBKEY)

and, with the Windows build:

  manifest-windows.txt         the same fields with a windows-amd64 line, for install.ps1
  manifest-windows.sig         its signature, by the same key
  kaskan-agent-windows-amd64.exe.gz

and, with the legacy build:

  manifest-windows-legacy.txt  the same fields with a windows-amd64-legacy line, for kaskan-agent.exe install
  manifest-windows-legacy.sig  its signature, by the same key
  kaskan-agent-windows-amd64-legacy.exe.gz

Each Windows build gets its own manifest: deployed Linux agents read manifest.txt
strictly and would refuse a line they do not know, and install.ps1 never sees the
legacy build. The legacy build checks its manifest with the release keys built into
it only, so a build signed with --allow-unpublished-key cannot install itself.

Usage (from the repository root):

  python deploy/sign-collector.py --build DIR --out DIR [--version 0.12.0] [--min-version 0.12.0] \\
      [--key-file PATH]

The private key (the raw 32 bytes in base64, one line) is read from stdin, or from
--key-file, which must be a regular file readable by its owner only (0600). It is
never taken from the arguments or the environment and stays in memory only. The
key must belong to one of the release keys unless --allow-unpublished-key is given
(own builds and test stands: such builds install only with the panel's installer,
and the agent refuses them as a self-update).

--min-version (default: the release version) is written into the signed manifest:
agents that saw it never install an older build afterwards, even when a panel
serves one that is newer than what they run.
"""

import argparse
import base64
import datetime
import getpass
import gzip
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.collector import dist  # noqa: E402 - backend/ is on sys.path only now

# e_machine of the ELF header: the binary must be built for its arch
ELF_MACHINE = {"amd64": 62, "arm64": 183}
# Machine of the PE/COFF header (IMAGE_FILE_MACHINE_AMD64)
PE_MACHINE = {"amd64": 0x8664, "amd64-legacy": 0x8664}
WINDOWS_PLATFORMS = (dist.WINDOWS, dist.WINDOWS_LEGACY)
# Go build info (runtime/debug.BuildInfo): the header the linker writes, then the Go version and the module and
# build settings as length-prefixed strings (Go 1.18+). With -trimpath Go leaves -ldflags out of it, so the
# release version (-X main.version=...) is looked for as a string in the rest of the binary.
GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
LEGACY_GO = "go1.20."
COLLECTOR_MODULE = "github.com/mihsergeev/kaskan/collector"


def go_buildinfo(data: bytes) -> tuple[str, str, int, int]:
    """The Go version and the build settings embedded in a Go binary, as `go version -m` shows them, and where
    that build info lies in the file."""
    pos = data.find(GO_BUILDINFO_MAGIC)
    while pos >= 0 and pos % 16:
        pos = data.find(GO_BUILDINFO_MAGIC, pos + 1)
    if pos < 0 or len(data) < pos + 32 or not data[pos + 15] & 2:
        raise ValueError("no Go build info (Go 1.18+ format)")

    def text(at: int) -> tuple[bytes, int]:
        size = shift = 0
        while True:
            if at >= len(data) or shift > 28:
                raise ValueError("broken Go build info")
            b = data[at]
            at += 1
            size |= (b & 0x7F) << shift
            shift += 7
            if b < 0x80:
                break
        if at + size > len(data):
            raise ValueError("broken Go build info")
        return data[at:at + size], at + size

    version, at = text(pos + 32)
    mod, end = text(at)
    if len(mod) >= 33 and mod[-17:-16] == b"\n":
        mod = mod[16:-16]  # the sentinels around the module info
    return version.decode("ascii", "replace"), mod.decode("utf-8", "replace"), pos, end


def check_build(data: bytes, name: str, version: str, legacy: bool) -> None:
    """Each slot holds the build it is meant for: the legacy slot a Go 1.20 build, the others a current Go,
    and every binary was built for this release (-X main.version=VERSION: the version string is in the binary
    outside the build info, where module versions are)."""
    try:
        go, settings, start, end = go_buildinfo(data)
    except ValueError as exc:
        sys.exit(f"{name}: {exc}")
    if legacy != go.startswith(LEGACY_GO):
        need = "Go 1.20 (legacy.mod)" if legacy else "a current Go, not 1.20"
        sys.exit(f"{name} is built with {go}: this slot needs {need}")
    if "path\t" + COLLECTOR_MODULE not in settings.splitlines():
        sys.exit(f"{name} is not a build of {COLLECTOR_MODULE}")
    needle = version.encode("ascii")
    if needle not in data[:start] and needle not in data[end:]:
        sys.exit(f"{name} is not built for {version}: build it with -ldflags \"-X main.version={version}\"")


def panel_version() -> str:
    text = (ROOT / "backend/app/config.py").read_text("utf-8")
    return re.search(r'^VERSION = "([^"]+)"', text, re.M).group(1)


def read_key_line(key_file: str) -> str:
    if key_file:
        path = Path(key_file)
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            sys.exit(f"--key-file: {path} is not a regular file")
        if os.name == "posix" and st.st_mode & 0o077:
            sys.exit(f"--key-file: {path} must be readable by its owner only (chmod 600)")
        return path.read_text("ascii").strip()
    if sys.stdin.isatty():
        return getpass.getpass("private signing key (base64): ").strip()
    return sys.stdin.readline().strip()


def load_key(key_file: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    line = read_key_line(key_file)
    try:
        raw = base64.b64decode(line, validate=True)
    except ValueError:
        sys.exit("expected the private key as base64 (raw 32 bytes)")
    if len(raw) != 32:
        sys.exit("expected 32 bytes of an ed25519 private key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def read_binary(build: Path, arch: str) -> bytes:
    plain, packed = build / f"kaskan-agent-linux-{arch}", build / f"kaskan-agent-linux-{arch}.gz"
    if plain.is_file():
        data = plain.read_bytes()
    elif packed.is_file():
        data = gzip.decompress(packed.read_bytes())
    else:
        sys.exit(f"{build} has no kaskan-agent-linux-{arch}")
    if data[:4] != b"\x7fELF" or len(data) < 20 or int.from_bytes(data[18:20], "little") != ELF_MACHINE[arch]:
        sys.exit(f"kaskan-agent-linux-{arch} is not a linux/{arch} ELF binary")
    return data


def read_windows_binary(build: Path, arch: str) -> bytes | None:
    """The Windows build, if the build directory has one: a PE image for windows/<arch>."""
    name = f"kaskan-agent-windows-{arch}.exe"
    plain, packed = build / name, build / f"{name}.gz"
    if plain.is_file():
        data = plain.read_bytes()
    elif packed.is_file():
        data = gzip.decompress(packed.read_bytes())
    else:
        return None
    pe = int.from_bytes(data[0x3C:0x40], "little") if len(data) >= 0x40 else 0
    if (data[:2] != b"MZ" or pe < 0x40 or len(data) < pe + 6 or data[pe:pe + 4] != b"PE\0\0"
            or int.from_bytes(data[pe + 4:pe + 6], "little") != PE_MACHINE[arch]):
        sys.exit(f"{name} is not a windows/{arch} PE binary")
    return data


def check_agent_keys() -> list[str]:
    """The keys built into the agent must be the release keys: otherwise agents would
    refuse (or trust) something other than what SECURITY.md lists."""
    release = list(dist.release_keys())
    agent = dist.parse_keys((ROOT / "collector/signing-keys.txt").read_text("ascii"))
    if not release:
        sys.exit("backend/app/collector/signing-keys.txt has no keys: add the public signing key first")
    if sorted(agent) != sorted(release):
        sys.exit("collector/signing-keys.txt differs from backend/app/collector/signing-keys.txt")
    return release


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--build", required=True, help="directory with kaskan-agent-linux-{amd64,arm64}[.gz] "
                    "and optionally kaskan-agent-windows-amd64[-legacy].exe[.gz]")
    ap.add_argument("--out", required=True, help="output directory (must be empty or missing)")
    ap.add_argument("--version", default=panel_version(), help="release version, default: backend VERSION")
    ap.add_argument("--min-version", default="", help="agents never go below this, default: --version")
    ap.add_argument("--key-file", default="", help="private key file (0600); default: one line from stdin")
    ap.add_argument("--allow-unpublished-key", action="store_true",
                    help="sign with a key that is not a release key (own builds, test stands)")
    args = ap.parse_args()

    release = check_agent_keys()
    build, out = Path(args.build), Path(args.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    binaries = {a: read_binary(build, a) for a in dist.ARCHES}
    win = {p: {a: b for a in dist.PLATFORM_ARCHES[p] if (b := read_windows_binary(build, a)) is not None}
           for p in WINDOWS_PLATFORMS}
    for arch, data in binaries.items():
        check_build(data, f"kaskan-agent-linux-{arch}", args.version, legacy=False)
    for p, built in win.items():
        for arch, data in built.items():
            check_build(data, f"kaskan-agent-windows-{arch}.exe", args.version, legacy=p == dist.WINDOWS_LEGACY)
    min_version = args.min_version or args.version
    released = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        manifest = dist.build_manifest(args.version, released, binaries, min_version)
        win_manifests = {p: dist.build_manifest(args.version, released, b, min_version, p)
                         for p, b in win.items() if b}
    except dist.DistError as exc:
        sys.exit(f"cannot build the manifest: {exc}")

    from cryptography.hazmat.primitives import serialization

    key = load_key(args.key_file)
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw)).decode()
    if pub not in release and not args.allow_unpublished_key:
        sys.exit("this private key is not one of the release keys (signing-keys.txt); "
                 "use --allow-unpublished-key for own builds")
    signature = dist.sign_manifest(key, manifest)
    win_signatures = {p: dist.sign_manifest(key, m) for p, m in win_manifests.items()}
    del key

    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.txt").write_bytes(manifest)
    # bytes, not text: write_text on Windows gives CRLF, and `base64 -d` on the server rejects the signature
    (out / "manifest.sig").write_bytes(f"{signature}\n".encode("ascii"))
    (out / "signing.pub").write_bytes(f"{pub}\n".encode("ascii"))
    for arch, data in binaries.items():
        (out / f"kaskan-agent-linux-{arch}.gz").write_bytes(gzip.compress(data, compresslevel=9, mtime=0))
    for p, m in win_manifests.items():
        mname, sname = dist.MANIFEST_FILES[p]
        (out / mname).write_bytes(m)
        (out / sname).write_bytes(f"{win_signatures[p]}\n".encode("ascii"))
        for arch, data in win[p].items():
            (out / dist.artifact_name(arch, p)).write_bytes(gzip.compress(data, compresslevel=9, mtime=0))

    # the same check the panel runs before serving the files
    checked = dist.load(str(out), pub)
    if not checked.ok or checked.version != args.version or checked.min_version != min_version:
        sys.exit(f"the written files do not verify: {checked.error}")
    for arch, data in binaries.items():
        packed = gzip.decompress((out / f"kaskan-agent-linux-{arch}.gz").read_bytes())
        if packed != data or checked.artifacts[arch][1] != len(data):
            sys.exit(f"kaskan-agent-linux-{arch}.gz does not match the manifest")
    for p in win_manifests:
        checked = dist.load(str(out), pub, p)
        if not checked.ok or checked.version != args.version:
            sys.exit(f"the written {p} files do not verify: {checked.error}")
        for arch, data in win[p].items():
            name = dist.artifact_name(arch, p)
            if gzip.decompress((out / name).read_bytes()) != data or checked.artifacts[arch][1] != len(data):
                sys.exit(f"{name} does not match {dist.MANIFEST_FILES[p][0]}")

    print(manifest.decode().rstrip())
    for p in WINDOWS_PLATFORMS:
        if p in win_manifests:
            print(win_manifests[p].decode().rstrip())
        else:
            # --out is always empty, so nothing stale is here; the panel's dist directory may still
            # hold an older signed build, which it would go on serving next to this release
            mname = dist.MANIFEST_FILES[p][0]
            print(f"no {p} build in --build: {mname} not written (the panel will answer 503 for it).\n"
                  "Replace the panel's dist directory with this one instead of copying over it, or remove "
                  f"{mname.removesuffix('.txt')}.* and {dist.artifact_name(dist.PLATFORM_ARCHES[p][0], p)} there.")
    print(f"signed by {dist.fingerprint(dist.decode_pubkey(pub))}"
          + ("" if pub in release else " (NOT a release key: agents will not self-update to it)"))
    print(f"written to {out}: " + ", ".join(sorted(p.name for p in out.iterdir())))
    print(f"panel: KASKAN_COLLECTOR_PUBKEY={pub}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
