"""Offline unit tests for deterministic Flex Consumption ZIP packaging and integrity verification."""

import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
import zipfile

from deploy import package


REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_fake_elf_x86_64() -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    struct.pack_into("<H", header, 18, 62)  # EM_X86_64
    return bytes(header)


def _populate_fake_site_packages(root: Path) -> None:
    files: dict[str, bytes] = {
        "azure/functions/__init__.py": b"# stub\n",
        "azure_functions-1.26.0.dist-info/WHEEL": b"Wheel-Version: 1.0\nTag: py3-none-any\n",
        "azure_functions-1.26.0.dist-info/METADATA": b"Name: azure-functions\nVersion: 1.26.0\n",
        "azure_functions-1.26.0.dist-info/RECORD": b"../../bin/ignored,sha256=abc,10\n",
        "azure_functions-1.26.0.dist-info/INSTALLER": b"pip\n",
        "cryptography/__init__.py": b"# stub\n",
        "cryptography/hazmat/bindings/_rust.abi3.so": _make_fake_elf_x86_64(),
        "cryptography-51.0.1.dist-info/WHEEL": (
            b"Wheel-Version: 1.0\nTag: cp311-abi3-manylinux_2_28_x86_64\n"
        ),
        "jwt/__init__.py": b"# stub\n",
        "pyjwt-2.15.1.dist-info/WHEEL": b"Wheel-Version: 1.0\nTag: py3-none-any\n",
        "webauthn/__init__.py": b"# stub\n",
        "webauthn-3.0.1.dist-info/WHEEL": b"Wheel-Version: 1.0\nTag: py3-none-any\n",
        "cffi-2.1.1.dist-info/WHEEL": (
            b"Wheel-Version: 1.0\n"
            b"Tag: cp312-cp312-manylinux_2_17_x86_64\n"
            b"Tag: cp312-cp312-manylinux2014_x86_64\n"
        ),
        # Non-deterministic / unwanted files that build_package must exclude.
        "bin/cffi-gen-src": b"#!/tmp/host-specific-venv/bin/python\n",
        "jwt/__pycache__/__init__.cpython-312.pyc": b"\x00\x00",
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def _rewrite_zip(
    src_zip: Path,
    dst_zip: Path,
    *,
    replacements: dict[str, bytes] | None = None,
    extra: dict[str, bytes] | None = None,
    remove: set[str] | None = None,
    override_date_time: dict[str, tuple[int, int, int, int, int, int]] | None = None,
    override_mode: dict[str, int] | None = None,
) -> None:
    replacements = replacements or {}
    extra = extra or {}
    remove = remove or set()
    override_date_time = override_date_time or {}
    override_mode = override_mode or {}

    entries: list[tuple[str, bytes, tuple[int, int, int, int, int, int], int]] = []
    with zipfile.ZipFile(src_zip, "r") as zf:
        for info in zf.infolist():
            if info.filename in remove:
                continue
            data = replacements.get(info.filename, zf.read(info.filename))
            dt = override_date_time.get(info.filename, info.date_time)
            mode = override_mode.get(info.filename, info.external_attr >> 16)
            entries.append((info.filename, data, dt, mode))

    for name, data in extra.items():
        dt = override_date_time.get(name, package.ZIP_TIMESTAMP)
        mode = override_mode.get(name, stat.S_IFREG | package.ZIP_FILE_MODE)
        entries.append((name, data, dt, mode))

    entries.sort(key=lambda item: item[0])
    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name, data, dt, mode in entries:
            info = zipfile.ZipInfo(filename=name, date_time=dt)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = package.ZIP_CREATE_SYSTEM
            info.external_attr = mode << 16
            out.writestr(info, data)


class PackageTests(unittest.TestCase):
    def test_deterministic_zip_build_metadata_exclusions_and_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            site_a = tmp_path / "site_a"
            site_b = tmp_path / "site_b"
            _populate_fake_site_packages(site_a)
            _populate_fake_site_packages(site_b)

            # Give site_b different mtimes and executable bits to prove build output is invariant.
            for path in site_b.rglob("*"):
                if path.is_file():
                    os.utime(path, (1_700_000_000, 1_700_000_000))
                    path.chmod(0o755)

            zip_a = tmp_path / "out_a" / "agent-github-guard-flex.zip"
            zip_b = tmp_path / "out_b" / "agent-github-guard-flex.zip"
            checksums_a = tmp_path / "out_a" / "SHA256SUMS.txt"

            report_a = package.build_package(
                REPO_ROOT,
                zip_a,
                site_packages_dir=site_a,
                checksums_path=checksums_a,
            )
            report_b = package.build_package(
                REPO_ROOT,
                zip_b,
                site_packages_dir=site_b,
            )

            self.assertEqual(report_a.sha256, report_b.sha256)
            self.assertEqual(zip_a.read_bytes(), zip_b.read_bytes())
            self.assertEqual(report_a.routes, package.EXPECTED_ROUTES)
            self.assertEqual(len(report_a.routes), 7)

            checksum_line = checksums_a.read_text(encoding="utf-8")
            self.assertEqual(checksum_line, f"{report_a.sha256}  {zip_a.name}\n")
            self.assertEqual(
                package.verify_checksum_file(checksums_a),
                {zip_a.name: report_a.sha256},
            )

            with zipfile.ZipFile(zip_a, "r") as zf:
                names = zf.namelist()
                self.assertEqual(names, sorted(names))
                self.assertIn("function_app.py", names)
                self.assertIn("host.json", names)
                self.assertIn("LICENSE", names)
                self.assertIn("github_guard/app.py", names)
                self.assertIn("approval_kit/LICENSE", names)
                self.assertIn(".python_packages/lib/site-packages/azure/functions/__init__.py", names)

                # Excluded paths and host-dependent files must never appear.
                for forbidden_prefix in (
                    "tests/",
                    "mcp_client/",
                    "local_server.py",
                    "deploy/",
                    ".python_packages/lib/site-packages/bin/",
                ):
                    self.assertFalse(
                        any(n == forbidden_prefix or n.startswith(forbidden_prefix) for n in names),
                        f"Unexpected entry matching {forbidden_prefix!r}",
                    )
                self.assertFalse(any(n.endswith("/RECORD") or n.endswith(".pyc") for n in names))

                for info in zf.infolist():
                    self.assertEqual(info.date_time, (2026, 1, 1, 0, 0, 0))
                    self.assertEqual(info.create_system, 3)
                    self.assertEqual(info.external_attr >> 16, stat.S_IFREG | 0o644)

    def test_verify_package_rejects_broken_host_json_routes_sha_metadata_and_forbidden_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            site = tmp_path / "site"
            _populate_fake_site_packages(site)
            good_zip = tmp_path / "good.zip"
            report = package.build_package(REPO_ROOT, good_zip, site_packages_dir=site)

            # Wrong expected SHA-256 fails.
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(good_zip, expected_sha256="0" * 64)

            # Bad host.json routePrefix fails.
            bad_host = tmp_path / "bad_host.zip"
            _rewrite_zip(
                good_zip,
                bad_host,
                replacements={
                    "host.json": json.dumps(
                        {
                            "version": "2.0",
                            "extensions": {"http": {"routePrefix": ""}},
                            "extensionBundle": {
                                "id": "Microsoft.Azure.Functions.ExtensionBundle",
                                "version": "[4.*, 5.0.0)",
                            },
                        }
                    ).encode("utf-8")
                },
            )
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(bad_host)

            # Missing one of the 7 HTTP routes fails.
            missing_route = tmp_path / "missing_route.zip"
            src = (REPO_ROOT / "function_app.py").read_text(encoding="utf-8")
            trimmed_src = src.replace('@app.route(route="healthz", methods=["GET"])\n', "")
            _rewrite_zip(
                good_zip,
                missing_route,
                replacements={"function_app.py": trimmed_src.encode("utf-8")},
            )
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(missing_route)

            # Forbidden files (tests/, mcp_client/, local_server.py) fail.
            for forbidden in ("tests/test_config.py", "mcp_client/github_guard_mcp.py", "local_server.py"):
                bad_forbidden = tmp_path / f"bad_{forbidden.replace('/', '_')}.zip"
                _rewrite_zip(good_zip, bad_forbidden, extra={forbidden: b"# forbidden\n"})
                with self.assertRaises(package.PackageVerificationError):
                    package.verify_package(bad_forbidden)

            # Non-deterministic timestamp fails.
            bad_time = tmp_path / "bad_time.zip"
            _rewrite_zip(good_zip, bad_time, override_date_time={"host.json": (2026, 5, 1, 12, 0, 0)})
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(bad_time)

            # Wrong POSIX permissions fail.
            bad_mode = tmp_path / "bad_mode.zip"
            _rewrite_zip(good_zip, bad_mode, override_mode={"host.json": stat.S_IFREG | 0o755})
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(bad_mode)

            # Incompatible wheel tag (> manylinux_2_28 or non-Linux) fails.
            bad_wheel = tmp_path / "bad_wheel.zip"
            _rewrite_zip(
                good_zip,
                bad_wheel,
                replacements={
                    ".python_packages/lib/site-packages/cryptography-51.0.1.dist-info/WHEEL": (
                        b"Wheel-Version: 1.0\nTag: cp311-abi3-manylinux_2_34_x86_64\n"
                    )
                },
            )
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(bad_wheel)

            # Non-x86_64 ELF shared library fails.
            bad_elf = tmp_path / "bad_elf.zip"
            arm64_elf = bytearray(_make_fake_elf_x86_64())
            struct.pack_into("<H", arm64_elf, 18, 183)  # EM_AARCH64
            _rewrite_zip(
                good_zip,
                bad_elf,
                replacements={
                    ".python_packages/lib/site-packages/cryptography/hazmat/bindings/_rust.abi3.so": bytes(
                        arm64_elf
                    )
                },
            )
            with self.assertRaises(package.PackageVerificationError):
                package.verify_package(bad_elf)

            # Corrupted SHA256SUMS.txt fails.
            bad_sums = tmp_path / "SHA256SUMS.txt"
            bad_sums.write_text(f"{'f' * 64}  {good_zip.name}\n", encoding="utf-8")
            with self.assertRaises(package.PackageVerificationError):
                package.verify_checksum_file(bad_sums)

            # Valid checksum verification still succeeds.
            good_sums = tmp_path / "GOOD_SHA256SUMS.txt"
            package.write_checksum_file(good_sums, [good_zip])
            self.assertEqual(package.verify_checksum_file(good_sums), {good_zip.name: report.sha256})

    def test_pip_command_targets_linux_x86_64_py312_manylinux_2_28(self):
        cmd = package.build_pip_install_command(
            REPO_ROOT / "requirements.txt",
            Path("/tmp/target"),
            python_executable="/usr/bin/python3.12",
        )
        self.assertIn("--only-binary=:all:", cmd)
        self.assertIn("--no-compile", cmd)
        self.assertIn("manylinux_2_28_x86_64", cmd)
        self.assertIn("3.12", cmd)
        self.assertIn("cp312", cmd)
        self.assertTrue(package.is_compatible_wheel_tag("cp311-abi3-manylinux_2_28_x86_64"))
        self.assertTrue(package.is_compatible_wheel_tag("cp312-cp312-manylinux_2_17_x86_64"))
        self.assertTrue(package.is_compatible_wheel_tag("cp312-cp312-manylinux2014_x86_64"))
        self.assertTrue(package.is_compatible_wheel_tag("py3-none-any"))
        self.assertFalse(package.is_compatible_wheel_tag("cp311-abi3-manylinux_2_34_x86_64"))
        self.assertFalse(package.is_compatible_wheel_tag("cp312-cp312-win_amd64"))
        self.assertFalse(package.is_compatible_wheel_tag("cp312-cp312-manylinux_2_28_aarch64"))


if __name__ == "__main__":
    unittest.main()
