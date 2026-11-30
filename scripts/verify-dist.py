import hashlib
import json
import plistlib
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
dist = root / "dist" / "ad-hoc"


def git(*arguments):
    return subprocess.run(["git", "-C", str(root), *arguments], check=True, capture_output=True).stdout


def require(condition, message):
    if not condition:
        sys.exit(f"verify-dist: {message}")


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


release = git("log", "-1", "--format=%H", "--", "dist/ad-hoc/build-info.json").decode().strip()
require(release, "no commit records dist/ad-hoc/build-info.json")
info = json.loads((dist / "build-info.json").read_text())
require(info["sourceDateEpoch"] == int(git("log", "-1", "--format=%ct", release)),
        f"sourceDateEpoch does not match the committer time of {release}")

with tempfile.TemporaryDirectory() as directory:
    source = Path(directory)
    archive = source / "source.tar"
    archive.write_bytes(git("archive", "--format=tar", release, "--", ".", ":(exclude)dist"))
    with tarfile.open(archive) as bundle:
        bundle.extractall(source / "tree", filter="tar")
    archive.unlink()
    tree = source / "tree"
    digest = subprocess.run([sys.executable, str(root / "scripts" / "tree-sha256.py"), str(tree), "dist"],
                            check=True, capture_output=True, text=True).stdout.strip()
    require(info["sourceTreeSha256"] == digest, f"sourceTreeSha256 does not match the source of {release}")
    identity = (tree / "Sources" / "cwru-ovpn" / "AppIdentity.swift").read_text()
    version = re.search(r'static let version = "([^"]+)"', identity)
    require(version and info["appVersion"] == version.group(1), "appVersion does not match AppIdentity.version")
    pins = dict(line.split("=", 1) for line in (tree / "scripts" / "dependency-pins.env").read_text().split() if "=" in line)
    require(info["openvpn3Commit"] == pins["OPENVPN3_PINNED_COMMIT"], "openvpn3Commit does not match the pin")
    require(info["asioCommit"] == pins["ASIO_PINNED_COMMIT"], "asioCommit does not match the pin")
    patch = tree / "scripts" / "patches" / info["openvpn3Patch"]["file"]
    require(info["openvpn3Patch"]["sha256"] == file_digest(patch), "openvpn3Patch digest does not match the patch")
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        require(file_digest(dist / name) == file_digest(tree / name), f"dist/ad-hoc/{name} differs from the release source")
    default_targets = re.search(r"MACOS_VERSIONS=\(([0-9 ]+)\)", (tree / "scripts" / "build-release-binaries.sh").read_text())
    require(default_targets, "the release build script does not declare its default targets")
    expected_targets = [f"{major}.0" for major in default_targets.group(1).split()]

sums = {}
for line in (dist / "SHA256SUMS").read_text().splitlines():
    digest, name = line.split("  ", 1)
    require(name not in sums, f"SHA256SUMS lists {name} more than once")
    require(file_digest(dist / name) == digest, f"{name} does not match SHA256SUMS")
    sums[name] = digest
require(info["configuration"] == "Release" and info["signing"] == "ad-hoc", "build-info.json does not describe an ad-hoc Release build")
expected_files = {f"cwru-ovpn-macos{target.split('.')[0]}-arm64-ad-hoc.app.tar.gz": target for target in expected_targets}
artifacts = {artifact["file"]: artifact for artifact in info["artifacts"]}
require(len(artifacts) == len(info["artifacts"]) and artifacts.keys() == expected_files.keys(),
        f"build-info.json must list exactly {', '.join(sorted(expected_files))}")
require(set(sums) == set(expected_files) | {"LICENSE", "THIRD_PARTY_NOTICES.md"}, "SHA256SUMS and build-info.json list different files")


def minimum_macos(executable):
    magic, cpu_type, _, file_type, command_count = struct.unpack_from("<IiiII", executable)
    require(magic == 0xFEEDFACF and cpu_type == 0x0100000C and file_type == 2, "the archived executable is not a thin arm64 Mach-O executable")
    offset = 32
    for _ in range(command_count):
        command, size = struct.unpack_from("<II", executable, offset)
        if command == 0x32:
            platform, version = struct.unpack_from("<II", executable, offset + 8)
            require(platform == 1, "the archived executable is not built for macOS")
            return f"{version >> 16}.{(version >> 8) & 0xFF}.{version & 0xFF}"
        offset += size
    return None


bundle_members = ("cwru-ovpn.app/Contents/Info.plist", "cwru-ovpn.app/Contents/MacOS/cwru-ovpn",
                  "cwru-ovpn.app/Contents/_CodeSignature/CodeResources")
for name, target in expected_files.items():
    artifact = artifacts[name]
    require(artifact["deploymentTarget"] == target, f"{name} is recorded for macOS {artifact['deploymentTarget']}, expected {target}")
    require(sums[name] == artifact["sha256"], f"{name} differs between build-info.json and SHA256SUMS")
    archive_check = subprocess.run(["/bin/bash", "-o", "pipefail", "-c", 'source "$1/scripts/common.sh" && validate_application_archive "$2"',
                                    "verify-dist", str(root), str(dist / name)], capture_output=True, text=True)
    require(archive_check.returncode == 0, f"{name} contains entries setup would reject: {archive_check.stderr.strip()}")
    with tempfile.TemporaryDirectory() as directory, tarfile.open(dist / name) as bundle:
        for path in bundle_members:
            try:
                member = bundle.getmember(path)
            except KeyError:
                member = None
            require(member is not None and member.isfile(), f"{name} lacks {path}")
        bundle.extractall(directory, filter="data")
        application = Path(directory) / "cwru-ovpn.app"
        plist = plistlib.loads((application / "Contents" / "Info.plist").read_bytes())
        minimum = minimum_macos((application / "Contents" / "MacOS" / "cwru-ovpn").read_bytes())
        signature = subprocess.run(["/bin/bash", "-c", 'source "$1/scripts/common.sh" && verify_ad_hoc_signature "$2"',
                                    "verify-dist", str(root), str(application)], capture_output=True, text=True)
        require(signature.returncode == 0, f"{name} does not carry a valid ad-hoc signature: {signature.stderr.strip()}")
    require(plist.get("CFBundleShortVersionString") == info["appVersion"], f"{name} contains version {plist.get('CFBundleShortVersionString')}")
    require(minimum == f"{target}.0", f"{name} contains an executable for macOS {minimum}, expected {target}.0")
print(f"verify-dist: dist/ad-hoc matches {release}")
