#!/usr/bin/env python3
"""Deterministic Azure Functions Flex Consumption (Linux x86_64, Python 3.12) packager."""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Sequence
import zipfile

ZIP_TIMESTAMP: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
ZIP_FILE_MODE: int = 0o644
ZIP_EXTERNAL_ATTR: int = (stat.S_IFREG | ZIP_FILE_MODE) << 16
ZIP_CREATE_SYSTEM: int = 3  # Unix

TARGET_PYTHON_VERSION = "3.12"
TARGET_ABI = "cp312"
TARGET_IMPLEMENTATION = "cp"
TARGET_PLATFORMS: tuple[str, ...] = (
    "manylinux_2_28_x86_64",
    "manylinux_2_17_x86_64",
    "manylinux2014_x86_64",
)
MAX_GLIBC_VERSION: tuple[int, int] = (2, 28)

SITE_PACKAGES_PREFIX = ".python_packages/lib/site-packages"
ROOT_FILES: tuple[str, ...] = ("function_app.py", "host.json", "LICENSE")
APP_DIRS: tuple[str, ...] = ("github_guard", "approval_kit")
DEFAULT_OUTPUT_REL = Path("dist") / "agent-github-guard-flex.zip"

EXPECTED_ROUTES: dict[str, tuple[str, ...]] = {
    "owner_enrollment": ("POST",),
    "egress/github": ("POST",),
    "policy": ("GET",),
    "write-grants/request": ("POST",),
    "write-grants/claim": ("POST",),
    "write-grants/revoke": ("POST",),
    "healthz": ("GET",),
}

REQUIRED_PACKAGE_MARKERS: tuple[str, ...] = (
    f"{SITE_PACKAGES_PREFIX}/azure/functions/__init__.py",
    f"{SITE_PACKAGES_PREFIX}/cryptography/__init__.py",
    f"{SITE_PACKAGES_PREFIX}/jwt/__init__.py",
    f"{SITE_PACKAGES_PREFIX}/webauthn/__init__.py",
)

FORBIDDEN_TOP_LEVEL: frozenset[str] = frozenset(
    {
        "tests",
        "mcp_client",
        "local_server.py",
        "deploy",
        ".git",
        ".github",
        ".venv",
        "venv",
        "dist",
        "build",
        "local.settings.json",
        "Dockerfile",
        ".dockerignore",
        ".gitignore",
        ".gitattributes",
        "README.md",
        "requirements.txt",
        "requirements-sdk.txt",
        "requirements-local.txt",
        "requirements-mcp.txt",
    }
)

FORBIDDEN_SUFFIXES: tuple[str, ...] = (
    ".pyc",
    ".pyo",
    ".pem",
    ".key",
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".pyd",
    ".dll",
    ".dylib",
)

NON_DETERMINISTIC_DIST_INFO_FILES: frozenset[str] = frozenset(
    {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json"}
)

_MANYLINUX_RE = re.compile(r"^manylinux_(\d+)_(\d+)_x86_64$")
_CP3_RE = re.compile(r"^cp3(\d+)$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CHECKSUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^/\r\n]+)$")


class PackageVerificationError(ValueError):
    """Raised when a built or inspected Flex Consumption ZIP fails integrity checks."""


@dataclass(frozen=True)
class PackageReport:
    zip_path: Path
    sha256: str
    size_bytes: int
    entry_count: int
    routes: dict[str, tuple[str, ...]]


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksum_file(checksum_path: Path, artifacts: Sequence[Path]) -> str:
    if not artifacts:
        raise ValueError("At least one artifact path is required to write checksums")
    lines: list[str] = []
    for artifact in sorted(artifacts, key=lambda p: p.name):
        if not artifact.is_file():
            raise FileNotFoundError(f"Artifact does not exist: {artifact}")
        lines.append(f"{compute_sha256(artifact)}  {artifact.name}\n")
    content = "".join(lines)
    checksum_path.parent.mkdir(parents=True, exist_ok=True)
    checksum_path.write_text(content, encoding="utf-8", newline="\n")
    return content


def verify_checksum_file(checksum_path: Path, base_dir: Path | None = None) -> dict[str, str]:
    root = base_dir if base_dir is not None else checksum_path.parent
    raw = checksum_path.read_text(encoding="utf-8")
    lines = [line for line in raw.splitlines() if line.strip()]
    if not lines:
        raise PackageVerificationError(f"Checksum file is empty: {checksum_path}")

    verified: dict[str, str] = {}
    for line in lines:
        match = _CHECKSUM_LINE_RE.match(line)
        if not match:
            raise PackageVerificationError(f"Malformed checksum line in {checksum_path}: {line!r}")
        expected_hex, filename = match.groups()
        if filename in verified:
            raise PackageVerificationError(f"Duplicate filename in {checksum_path}: {filename!r}")
        target = root / filename
        if not target.is_file():
            raise PackageVerificationError(f"Missing artifact referenced in {checksum_path}: {filename}")
        actual_hex = compute_sha256(target)
        if actual_hex != expected_hex:
            raise PackageVerificationError(
                f"SHA-256 mismatch for {filename}: expected {expected_hex}, got {actual_hex}"
            )
        verified[filename] = actual_hex
    return verified


def build_pip_install_command(
    requirements_file: Path,
    target_dir: Path,
    *,
    python_executable: str = sys.executable,
) -> list[str]:
    cmd = [
        python_executable,
        "-m",
        "pip",
        "install",
        "--no-cache-dir",
        "--disable-pip-version-check",
        "--only-binary=:all:",
        "--no-compile",
        "--implementation",
        TARGET_IMPLEMENTATION,
        "--python-version",
        TARGET_PYTHON_VERSION,
        "--abi",
        TARGET_ABI,
    ]
    for platform in TARGET_PLATFORMS:
        cmd.extend(["--platform", platform])
    cmd.extend(["--target", str(target_dir), "-r", str(requirements_file)])
    return cmd


def install_dependencies(
    requirements_file: Path,
    target_dir: Path,
    *,
    python_executable: str = sys.executable,
) -> None:
    if not requirements_file.is_file():
        raise FileNotFoundError(f"Requirements file not found: {requirements_file}")
    cmd = build_pip_install_command(
        requirements_file,
        target_dir,
        python_executable=python_executable,
    )
    subprocess.run(cmd, check=True)


def _should_skip_app_path(rel_parts: tuple[str, ...]) -> bool:
    if any(part == "__pycache__" or part.startswith(".") for part in rel_parts):
        return True
    name = rel_parts[-1]
    return name.endswith((".pyc", ".pyo"))


def _should_skip_site_package_path(rel_parts: tuple[str, ...]) -> bool:
    if not rel_parts:
        return True
    if rel_parts[0] == "bin":
        return True
    if any(part == "__pycache__" for part in rel_parts):
        return True
    name = rel_parts[-1]
    if name.endswith((".pyc", ".pyo")):
        return True
    if len(rel_parts) == 2 and rel_parts[0].endswith(".dist-info") and name in NON_DETERMINISTIC_DIST_INFO_FILES:
        return True
    return False


def _collect_tree(
    base_dir: Path,
    arc_prefix: str,
    *,
    skip_predicate,
) -> dict[str, Path]:
    if not base_dir.is_dir():
        raise FileNotFoundError(f"Directory not found: {base_dir}")
    entries: dict[str, Path] = {}
    for root, dirs, files in os.walk(base_dir, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(base_dir)

        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            dir_path = root_path / dirname
            if dir_path.is_symlink():
                raise PackageVerificationError(f"Refusing to package symlink directory: {dir_path}")
            rel_parts = (*rel_root.parts, dirname)
            if not skip_predicate(rel_parts):
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs

        for filename in sorted(files):
            file_path = root_path / filename
            if file_path.is_symlink():
                raise PackageVerificationError(f"Refusing to package symlink file: {file_path}")
            rel_parts = (*rel_root.parts, filename)
            if skip_predicate(rel_parts):
                continue
            arcname = "/".join((arc_prefix, *rel_parts))
            entries[arcname] = file_path
    return entries


def collect_package_entries(repo_root: Path, site_packages_dir: Path) -> list[tuple[str, Path]]:
    entries: dict[str, Path] = {}

    for filename in ROOT_FILES:
        path = repo_root / filename
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(f"Required root file missing or invalid: {path}")
        entries[filename] = path

    for dirname in APP_DIRS:
        entries.update(
            _collect_tree(
                repo_root / dirname,
                dirname,
                skip_predicate=_should_skip_app_path,
            )
        )

    entries.update(
        _collect_tree(
            site_packages_dir,
            SITE_PACKAGES_PREFIX,
            skip_predicate=_should_skip_site_package_path,
        )
    )

    return sorted(entries.items(), key=lambda item: item[0])


def write_deterministic_zip(entries: Sequence[tuple[str, Path]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        output_path,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as zf:
        for arcname, source_path in sorted(entries, key=lambda item: item[0]):
            info = zipfile.ZipInfo(filename=arcname, date_time=ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = ZIP_CREATE_SYSTEM
            info.external_attr = ZIP_EXTERNAL_ATTR
            zf.writestr(info, source_path.read_bytes())


def extract_function_routes(source: str) -> dict[str, tuple[str, ...]]:
    try:
        tree = ast.parse(source, filename="function_app.py")
    except SyntaxError as exc:
        raise PackageVerificationError(f"Invalid Python syntax in function_app.py: {exc}") from exc

    routes: dict[str, tuple[str, ...]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call):
                continue
            func = dec.func
            if not (
                isinstance(func, ast.Attribute)
                and func.attr == "route"
                and isinstance(func.value, ast.Name)
                and func.value.id == "app"
            ):
                continue

            route_node = dec.args[0] if dec.args else None
            methods_node = None
            for kw in dec.keywords:
                if kw.arg == "route":
                    route_node = kw.value
                elif kw.arg == "methods":
                    methods_node = kw.value

            if not isinstance(route_node, ast.Constant) or not isinstance(route_node.value, str):
                raise PackageVerificationError(f"Route decorator on {node.name} must use a string literal route")
            if not isinstance(methods_node, (ast.List, ast.Tuple)) or not methods_node.elts:
                raise PackageVerificationError(f"Route decorator on {node.name} must declare literal HTTP methods")

            methods: list[str] = []
            for elt in methods_node.elts:
                if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
                    raise PackageVerificationError(f"Non-string HTTP method in route {route_node.value!r}")
                methods.append(elt.value.upper())

            route_name = route_node.value.lstrip("/")
            if route_name in routes:
                raise PackageVerificationError(f"Duplicate HTTP route in function_app.py: {route_name!r}")
            routes[route_name] = tuple(sorted(set(methods)))
    return routes


def _verify_host_json(raw: bytes) -> None:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageVerificationError(f"Invalid host.json: {exc}") from exc
    if not isinstance(data, dict):
        raise PackageVerificationError("host.json must be a JSON object")
    if data.get("version") != "2.0":
        raise PackageVerificationError(f"host.json version must be '2.0', got {data.get('version')!r}")
    extensions = data.get("extensions")
    http_ext = extensions.get("http") if isinstance(extensions, dict) else None
    if not isinstance(http_ext, dict) or http_ext.get("routePrefix") != "api":
        raise PackageVerificationError("host.json must set extensions.http.routePrefix to 'api'")
    bundle = data.get("extensionBundle")
    if (
        not isinstance(bundle, dict)
        or bundle.get("id") != "Microsoft.Azure.Functions.ExtensionBundle"
        or not isinstance(bundle.get("version"), str)
        or not bundle["version"].strip()
    ):
        raise PackageVerificationError("host.json must declare Microsoft.Azure.Functions.ExtensionBundle")


def _verify_elf_x86_64(arcname: str, data: bytes) -> None:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise PackageVerificationError(f"Shared library is not an ELF binary: {arcname}")
    ei_class = data[4]
    ei_data = data[5]
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if ei_class != 2 or ei_data != 1 or e_machine != 62:
        raise PackageVerificationError(
            f"Shared library is not Linux x86_64 ELF64 (class={ei_class}, data={ei_data}, machine={e_machine}): {arcname}"
        )


def is_compatible_wheel_tag(tag: str) -> bool:
    parts = tag.strip().split("-")
    if len(parts) != 3:
        return False
    py_tag, abi_tag, plat_tag = parts

    if plat_tag == "any":
        plat_ok = True
    elif plat_tag in {"manylinux1_x86_64", "manylinux2010_x86_64", "manylinux2014_x86_64"}:
        plat_ok = True
    else:
        match = _MANYLINUX_RE.match(plat_tag)
        plat_ok = bool(match and (int(match.group(1)), int(match.group(2))) <= MAX_GLIBC_VERSION)

    if not plat_ok:
        return False

    if abi_tag == "none":
        py_parts = set(py_tag.split("."))
        return bool(py_parts & {"py3", "py312", "cp312"})
    if abi_tag == "abi3":
        match = _CP3_RE.match(py_tag)
        return bool(match and int(match.group(1)) <= 12)
    return py_tag == "cp312" and abi_tag == "cp312"


def _verify_wheel_metadata(arcname: str, data: bytes) -> None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PackageVerificationError(f"Invalid UTF-8 in {arcname}: {exc}") from exc
    tags = [line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("Tag:")]
    if not tags:
        raise PackageVerificationError(f"No Tag entries in wheel metadata: {arcname}")
    if not any(is_compatible_wheel_tag(tag) for tag in tags):
        raise PackageVerificationError(
            f"Incompatible wheel tags for Linux x86_64 Python 3.12 (<= manylinux_2_28) in {arcname}: {tags}"
        )


def verify_package(zip_path: Path, *, expected_sha256: str | None = None) -> PackageReport:
    if not zip_path.is_file():
        raise PackageVerificationError(f"Package archive not found: {zip_path}")

    actual_sha256 = compute_sha256(zip_path)
    if expected_sha256 is not None:
        normalized = expected_sha256.strip().lower()
        if not _SHA256_HEX_RE.match(normalized):
            raise PackageVerificationError(f"Invalid expected SHA-256 digest: {expected_sha256!r}")
        if actual_sha256 != normalized:
            raise PackageVerificationError(
                f"Package SHA-256 mismatch: expected {normalized}, got {actual_sha256}"
            )

    try:
        zf = zipfile.ZipFile(zip_path, mode="r")
    except zipfile.BadZipFile as exc:
        raise PackageVerificationError(f"Invalid ZIP archive: {exc}") from exc

    with zf:
        bad_entry = zf.testzip()
        if bad_entry is not None:
            raise PackageVerificationError(f"Corrupt ZIP entry: {bad_entry}")

        infos = zf.infolist()
        if not infos:
            raise PackageVerificationError("ZIP archive is empty")

        names: list[str] = []
        seen: set[str] = set()
        for info in infos:
            name = info.filename
            if name in seen:
                raise PackageVerificationError(f"Duplicate ZIP entry: {name}")
            seen.add(name)
            names.append(name)

            if name.endswith("/") or name.startswith("/") or "\\" in name:
                raise PackageVerificationError(f"Invalid ZIP entry path: {name}")
            parts = name.split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise PackageVerificationError(f"Unsafe ZIP entry path: {name}")

            if info.date_time != ZIP_TIMESTAMP:
                raise PackageVerificationError(
                    f"Non-deterministic timestamp on {name}: expected {ZIP_TIMESTAMP}, got {info.date_time}"
                )
            if info.create_system != ZIP_CREATE_SYSTEM:
                raise PackageVerificationError(
                    f"Non-Unix create_system on {name}: expected {ZIP_CREATE_SYSTEM}, got {info.create_system}"
                )
            mode = info.external_attr >> 16
            if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != ZIP_FILE_MODE:
                raise PackageVerificationError(
                    f"Unexpected POSIX mode on {name}: expected 0o100644, got {oct(mode)}"
                )

            top = parts[0]
            if top in FORBIDDEN_TOP_LEVEL:
                raise PackageVerificationError(f"Forbidden top-level path in ZIP: {name}")
            if "__pycache__" in parts:
                raise PackageVerificationError(f"Forbidden __pycache__ entry in ZIP: {name}")
            if name.startswith(f"{SITE_PACKAGES_PREFIX}/bin/"):
                raise PackageVerificationError(f"Forbidden host script in ZIP: {name}")
            basename = parts[-1]
            if basename.startswith(".env") or basename.endswith(FORBIDDEN_SUFFIXES):
                raise PackageVerificationError(f"Forbidden file in ZIP: {name}")

        if names != sorted(names):
            raise PackageVerificationError("ZIP entries are not sorted deterministically")

        required = {
            *ROOT_FILES,
            "github_guard/__init__.py",
            "github_guard/app.py",
            "approval_kit/__init__.py",
            "approval_kit/LICENSE",
            *REQUIRED_PACKAGE_MARKERS,
        }
        missing = sorted(required - seen)
        if missing:
            raise PackageVerificationError(f"Missing required files in ZIP: {missing}")

        _verify_host_json(zf.read("host.json"))

        try:
            function_app_source = zf.read("function_app.py").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PackageVerificationError(f"Invalid UTF-8 in function_app.py: {exc}") from exc
        routes = extract_function_routes(function_app_source)
        if routes != EXPECTED_ROUTES:
            raise PackageVerificationError(
                f"HTTP routes mismatch in function_app.py: expected {EXPECTED_ROUTES!r}, got {routes!r}"
            )

        for name in names:
            if not name.startswith(f"{SITE_PACKAGES_PREFIX}/"):
                continue
            if name.endswith(".so"):
                _verify_elf_x86_64(name, zf.read(name))
            elif name.endswith(".dist-info/WHEEL"):
                _verify_wheel_metadata(name, zf.read(name))

    return PackageReport(
        zip_path=zip_path,
        sha256=actual_sha256,
        size_bytes=zip_path.stat().st_size,
        entry_count=len(names),
        routes=routes,
    )


def build_package(
    repo_root: Path,
    output_path: Path,
    *,
    site_packages_dir: Path | None = None,
    checksums_path: Path | None = None,
    python_executable: str = sys.executable,
) -> PackageReport:
    repo_root = repo_root.resolve()
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="github-guard-pkg-") as tmp:
        tmp_dir = Path(tmp)
        if site_packages_dir is None:
            deps_dir = tmp_dir / "site-packages"
            deps_dir.mkdir(parents=True, exist_ok=True)
            install_dependencies(
                repo_root / "requirements.txt",
                deps_dir,
                python_executable=python_executable,
            )
        else:
            deps_dir = site_packages_dir.resolve()

        entries = collect_package_entries(repo_root, deps_dir)

        fd, tmp_zip_name = tempfile.mkstemp(
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            dir=str(output_path.parent),
        )
        os.close(fd)
        tmp_zip = Path(tmp_zip_name)
        try:
            write_deterministic_zip(entries, tmp_zip)
            report = verify_package(tmp_zip)
            os.replace(tmp_zip, output_path)
        except Exception:
            tmp_zip.unlink(missing_ok=True)
            raise

    verified_report = verify_package(output_path, expected_sha256=report.sha256)
    if checksums_path is not None:
        checksums_resolved = checksums_path.resolve()
        write_checksum_file(checksums_resolved, [output_path])
        verify_checksum_file(checksums_resolved, base_dir=output_path.parent)
    return verified_report


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Build and verify a deterministic Azure Functions Flex Consumption ZIP."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=default_root,
        help="Repository root directory (default: parent of deploy/)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=default_root / DEFAULT_OUTPUT_REL,
        help="Output ZIP path (default: dist/agent-github-guard-flex.zip)",
    )
    parser.add_argument(
        "--checksums",
        type=Path,
        default=None,
        help="Optional SHA256SUMS.txt output path (or checksum file to verify with --verify-only)",
    )
    parser.add_argument(
        "--site-packages",
        type=Path,
        default=None,
        help="Optional pre-populated site-packages directory instead of running pip",
    )
    parser.add_argument(
        "--verify-only",
        type=Path,
        default=None,
        help="Verify an existing ZIP archive without building",
    )
    parser.add_argument(
        "--expected-sha256",
        type=str,
        default=None,
        help="Expected SHA-256 hex digest when verifying",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.verify_only is not None:
        report = verify_package(args.verify_only.resolve(), expected_sha256=args.expected_sha256)
        if args.checksums is not None:
            verify_checksum_file(args.checksums.resolve(), base_dir=args.verify_only.resolve().parent)
    else:
        report = build_package(
            args.repo_root,
            args.output,
            site_packages_dir=args.site_packages,
            checksums_path=args.checksums,
        )

    print(
        f"Verified {report.zip_path} "
        f"(entries={report.entry_count}, routes={len(report.routes)}, "
        f"bytes={report.size_bytes}, sha256={report.sha256})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
