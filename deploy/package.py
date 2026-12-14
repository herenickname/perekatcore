#!/usr/bin/env python3
"""Verify two existing Linux builds and package them into a new release directory."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import tarfile


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "perekat-m3"
OLD_RELEASE = ROOT / "dist" / PACKAGE
MACHINES = {"amd64": 62, "arm64": 183}
ASSETS = ("index.html", "app.css", "app.js")
FILES = {
    "README.md": ROOT / "deploy/RELEASE.ru.md",
    "README.ru.md": ROOT / "README.ru.md",
    "systemd/perekat-client.service": ROOT / "deploy/systemd/perekat-client.service",
    "systemd/perekat-server.service": ROOT / "deploy/systemd/perekat-server.service",
    "examples/client.json": ROOT / "deploy/examples/client.json",
    "examples/server.json": ROOT / "deploy/examples/server.json",
}


def read(path):
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError(f"expected a regular file without symlinks: {path}")
    data = path.read_bytes()
    if not data:
        raise ValueError(f"empty input: {path}")
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksums(directory):
    sums = {}
    for line in read(directory / "SHA256SUMS").decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](perekatd-linux-(?:amd64|arm64))", line)
        if not match or match[2] in sums:
            raise ValueError("invalid or duplicate SHA256SUMS entry")
        sums[match[2]] = match[1].lower()
    if len(sums) != len(MACHINES):
        raise ValueError("SHA256SUMS must list both Linux binaries")
    return sums


def verify_elf(name, data, machine, assets):
    # ELF64, little endian, System V or Linux ABI, ET_EXEC or PIE.
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01" or data[7] not in (0, 3):
        raise ValueError(f"{name}: invalid Linux ELF64 header")
    kind, arch, version = struct.unpack_from("<HHI", data, 16)
    if arch != machine or version != 1 or kind not in (2, 3):
        raise ValueError(f"{name}: wrong architecture or executable type")
    entry, table = struct.unpack_from("<QQ", data, 24)
    stride, count = struct.unpack_from("<HH", data, 54)
    if stride != 56 or not count or table + stride * count > len(data):
        raise ValueError(f"{name}: invalid ELF program headers")
    executable = False
    for i in range(count):
        tag, flags, offset, addr, _, size = struct.unpack_from("<IIQQQQ", data, table + i * stride)
        if tag == 1:  # PT_LOAD
            if offset + size > len(data):
                raise ValueError(f"{name}: truncated ELF segment")
            executable |= bool(flags & 1 and addr <= entry < addr + size)
    if not executable:
        raise ValueError(f"{name}: missing executable entry point")
    for asset, expected in assets.items():
        if expected not in data:
            raise ValueError(f"{name}: missing or outdated embedded web/{asset}")


def release_files():
    files = {name: read(path) for name, path in FILES.items()}
    for name, data in files.items():
        if re.search(rb"-----BEGIN [^-]*PRIVATE KEY-----", data):
            raise ValueError(f"{name}: embedded private key")
    for role, peer in (("client", "SERVER"), ("server", "CLIENT")):
        name = f"examples/{role}.json"
        config = json.loads(files[name])
        if (not isinstance(config, dict) or config.get("role") != role
                or config.get("peer_public_key") != f"<{peer}_NOISE_PUBLIC_KEY_HEX_64>"
                or "identity" in config or "private_key" in config or "gre_key" in config):
            raise ValueError(f"{name}: expected an unconfigured example")
    return files


def archive(binary, files):
    # Construct every member explicitly. Local mtimes, uid/gid, paths, xattrs
    # and the release directory name must never enter the archive.
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=buf, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for directory in ("", "bin", "examples", "systemd"):
                info = tarfile.TarInfo(f"{PACKAGE}/{directory}".rstrip("/"))
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            for name, data in sorted({**files, "bin/perekatd": binary}.items()):
                info = tarfile.TarInfo(f"{PACKAGE}/{name}")
                info.mode = 0o755 if name == "bin/perekatd" else 0o644
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def package(source, out):
    if out.exists() or out.is_symlink():
        raise FileExistsError(f"output already exists: {out}")
    out = out.resolve()
    if OLD_RELEASE.resolve() in out.parents:
        raise ValueError("cannot create files in the previous release")
    source = source.resolve(strict=True)
    expected = checksums(source)
    assets = {name: read(ROOT / "web" / name) for name in ASSETS}
    output = {}
    for arch, machine in MACHINES.items():
        name = f"perekatd-linux-{arch}"
        binary = read(source / name)
        if digest(binary) != expected[name]:
            raise ValueError(f"{name}: SHA-256 mismatch")
        verify_elf(name, binary, machine, assets)
        output[name] = binary
    files = release_files()
    for arch in MACHINES:
        output[f"{PACKAGE}-linux-{arch}.tar.gz"] = archive(output[f"perekatd-linux-{arch}"], files)
    output["SHA256SUMS"] = "".join(
        f"{digest(data)}  {name}\n" for name, data in output.items()
    ).encode("ascii")

    # Reserve the name only after all inputs and outputs are ready. An
    # exclusive mkdir preserves even an empty directory created by a racer.
    out.mkdir(parents=True, exist_ok=False)
    created = []
    try:
        for name, data in output.items():
            path = out / name
            with path.open("xb") as f:
                created.append(path)
                f.write(data)
                os.fchmod(f.fileno(), 0o755 if name.startswith("perekatd-") else 0o644)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        out.rmdir()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "target/dashboard",
                        help="verified Linux binaries and SHA256SUMS (default: target/dashboard)")
    parser.add_argument("--out", type=Path, required=True, help="new directory, e.g. dist/perekat-release")
    args = parser.parse_args()
    try:
        package(args.input, args.out)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.error(str(error))
    print(f"Packaged both Linux architectures in {args.out}")


if __name__ == "__main__":
    main()
