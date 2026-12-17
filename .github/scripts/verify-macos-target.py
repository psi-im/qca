#!/usr/bin/env python3
"""Verify architecture and maximum recorded macOS deployment target of Mach-O files."""
import argparse
from pathlib import Path
import re
import subprocess


def output(*command):
    return subprocess.check_output(command, text=True)


def version(value):
    parts = tuple(int(part) for part in value.split("."))
    return parts + (0,) * (3 - len(parts))


def min_versions(load_commands):
    command = None
    for line in load_commands.splitlines():
        fields = line.split()
        if len(fields) != 2:
            continue
        key, value = fields
        if key == "cmd":
            command = value
        elif (command == "LC_BUILD_VERSION" and key == "minos"
              or command == "LC_VERSION_MIN_MACOSX" and key == "version"):
            yield version(value)


def verify(path, arch, target):
    archs = output("lipo", "-archs", str(path)).split()
    if arch not in archs:
        raise RuntimeError(f"{path}: expected {arch}, got {archs}")
    versions = list(min_versions(output("otool", "-arch", arch, "-l", str(path))))
    if not versions:
        raise RuntimeError(f"{path}: no macOS deployment target was recorded")
    maximum = max(versions)
    displayed = ".".join(str(x) for x in maximum)
    print(f"{path}: {arch}, maximum recorded deployment target {displayed}", flush=True)
    if maximum > version(target):
        raise RuntimeError(f"{path}: deployment target exceeds {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shared-openssl", action="store_true",
                        help="require and allow the relocatable shared OpenSSL runtime in an SDK")
    parser.add_argument("arch", choices=["arm64", "x86_64"])
    parser.add_argument("target")
    parser.add_argument("paths", type=Path, nargs="+")
    args = parser.parse_args()
    for path in args.paths:
        if path.is_dir():
            binaries = [p for p in path.rglob("*") if p.is_file() and not p.is_symlink()
                        and "Mach-O" in output("file", "-b", str(p))]
            if not binaries:
                raise RuntimeError(f"{path}: no Mach-O binaries found")
            if args.shared_openssl:
                for name in ("libssl.3.dylib", "libcrypto.3.dylib"):
                    if not (path / "lib" / name).is_file():
                        raise RuntimeError(f"{path}: missing {name}")
            for binary in binaries:
                verify(binary, args.arch, args.target)
                deps = output("otool", "-arch", args.arch, "-L", str(binary))
                for line in deps.splitlines()[1:]:
                    dependency = line.strip().split(" (compatibility version", 1)[0]
                    if re.search(r"(?:^|/)lib(?:crypto|ssl)\S*\.dylib$", dependency):
                        if not args.shared_openssl or dependency not in {
                            "@rpath/libcrypto.3.dylib",
                            "@rpath/libssl.3.dylib",
                            "@loader_path/libcrypto.3.dylib",
                        }:
                            raise RuntimeError(f"{binary}: unexpected OpenSSL dependency {dependency}")
        else:
            verify(path, args.arch, args.target)


if __name__ == "__main__":
    main()
