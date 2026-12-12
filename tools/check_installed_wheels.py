"""Check the exact six-wheel installation on one RFC-0010 platform.

Use the standard library until the artifacts have been checked. Run smoke
with python -I after a hash-locked runtime install and offline wheel install.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import platform
import re
import subprocess
import sys
import sysconfig
from importlib.metadata import version
from pathlib import Path

MODULES = (
    "cryptography_suite",
    "cryptography_suite_aws_kms",
    "cryptography_suite_azure_keyvault",
    "cryptography_suite_gcp_kms",
    "cryptography_suite_hashicorp_vault",
    "cryptography_suite_opentelemetry",
)
TARGETS = (
    "ubuntu-24.04-x64",
    "ubuntu-24.04-arm64",
    "macos-14plus-arm64",
    "macos-14plus-x64",
    "windows-2025-x64",
    "windows-11-x64",
)
MINORS = ("3.12", "3.13", "3.14")


def inventory(directory: Path) -> tuple[str, dict[str, str]]:
    """Bind the complete set of filenames and digests before pip sees a glob."""
    files = sorted(directory.glob("*.whl"))
    core = [p for p in files if p.name.startswith("cryptography_suite-")]
    if len(core) != 1:
        raise ValueError("expected one core wheel")
    match = re.fullmatch(
        r"cryptography_suite-([a-z0-9.]+)-py3-none-any\.whl", core[0].name
    )
    if not match:
        raise ValueError("unexpected wheel name")
    release = match[1]
    expected = {f"{name}-{release}-py3-none-any.whl" for name in MODULES}
    if {p.name for p in files} != expected:
        raise ValueError("expected six matching wheels and no extras")
    return release, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def fingerprint(files: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode("ascii")).hexdigest()


def check_matrix(reports: Path, release: str, files: dict[str, str]) -> None:
    """Reconcile the reports with a trusted build. Verify provenance separately."""
    missing = {(target, minor) for target in TARGETS for minor in MINORS}
    for path in sorted(reports.rglob("wheel-test.json")):
        report = json.loads(path.read_text(encoding="utf-8-sig"))
        if (
            report["installed_wheel_checks"] != "passed"
            or report["version"] != release
            or report["digests"] != files
            or not re.fullmatch(r"3\.\d+\.\d+", report["python"])
            or not all(report[key] for key in ("os", "cryptography", "openssl"))
        ):
            raise ValueError(f"inconsistent wheel report: {path}")
        pair = (report["target"], report["python"].rsplit(".", 1)[0])
        if pair not in missing:
            raise ValueError(f"duplicate or unexpected platform: {pair}")
        missing.remove(pair)
    if missing:
        raise ValueError(f"missing wheel reports: {sorted(missing)}")


def host() -> str:
    machine = platform.machine().lower()
    arch = {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(machine, machine)
    if sys.maxsize < 2**32 or sys.implementation.name != "cpython":
        raise ValueError("expected 64-bit CPython")
    if sys.platform == "win32":
        win = sys.getwindowsversion()
        if win.product_type == 1 and win.build >= 22000:
            return f"windows-11-{arch}"
        if win.product_type == 3 and win.build == 26100:
            return f"windows-2025-{arch}"
    if sys.platform == "linux":
        info = platform.freedesktop_os_release()
        return f"{info['ID']}-{info['VERSION_ID']}-{arch}"
    if sys.platform == "darwin" and int(platform.mac_ver()[0].split(".")[0]) >= 14:
        return f"macos-14plus-{arch}"
    raise ValueError("unrecognized release platform")


def smoke(release: str) -> str:
    if not sys.flags.isolated:
        raise ValueError("invoke with python -I to exclude checkout and user imports")
    site = Path(sysconfig.get_path("purelib")).resolve()
    for module in MODULES:
        origin = Path(importlib.import_module(module).__file__ or "").resolve()
        if origin != site / module / "__init__.py" or version(module) != release:
            raise ValueError(f"{module} did not load from the expected installation")

    from cryptography_suite import (
        ContextMismatchError,
        EncryptionContext,
        Policy,
        Protector,
    )
    from cryptography_suite.audit.chain import HybridSigningKey
    from cryptography_suite.providers.hpke import (
        HpkeKem,
        HpkeRecipientProvider,
        generate_private_key,
    )

    context = EncryptionContext({"tenant": "synthetic"}, purpose="wheel-test")
    other = EncryptionContext({"tenant": "other"}, purpose="wheel-test")
    for kem in (HpkeKem.X25519, HpkeKem.MLKEM768_X25519, HpkeKem.MLKEM1024_P384):
        provider = HpkeRecipientProvider()
        key = provider.add_identity("probe", generate_private_key(kem))
        protector = Protector(provider=provider, policy=Policy(), primary_key=key)
        envelope = protector.seal(b"wheel-test", context=context)
        if protector.open(envelope, context=context) != b"wheel-test":
            raise ValueError("round trip failed")
        try:
            protector.open(envelope, context=other)
        except ContextMismatchError:
            pass
        else:
            raise ValueError("wrong tenant accepted")
    signer = HybridSigningKey.generate()
    signer.public_key().verify(signer.sign(b"wheel-test"), b"wheel-test")
    command = [
        sys.executable,
        "-I",
        "-m",
        "cryptography_suite.cli",
        "--output",
        "json",
        "doctor",
    ]
    report = json.loads(subprocess.check_output(command))
    if report["status"] != "ok" or report["result"]["cryptosuite_version"] != release:
        raise ValueError("installed CLI does not match the wheels")
    return str(report["result"]["openssl_version"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("digest", "verify", "smoke", "matrix"))
    parser.add_argument("--directory", type=Path, default=Path("dist"))
    parser.add_argument("--reports", type=Path)
    parser.add_argument("--expected")
    parser.add_argument("--target")
    parser.add_argument("--python")
    args = parser.parse_args()
    release, files = inventory(args.directory)
    actual = fingerprint(files)
    if args.action == "digest":
        print(actual)
        return
    if actual != args.expected:
        raise SystemExit("wheel set digest mismatch")
    if args.action == "verify":
        return
    if args.action == "matrix":
        if args.reports is None:
            parser.error("matrix requires --reports")
        check_matrix(args.reports, release, files)
        print(f"{len(TARGETS) * len(MINORS)} reports match {release} {actual}")
        return
    target = host()
    if args.target != target or args.python != ".".join(
        platform.python_version_tuple()[:2]
    ):
        raise SystemExit("interpreter or platform differs from the requested tuple")
    openssl = smoke(release)
    print(
        json.dumps(
            {
                "target": target,
                "python": platform.python_version(),
                "os": platform.platform(),
                "cryptography": version("cryptography"),
                "openssl": openssl,
                "version": release,
                "digests": files,
                "installed_wheel_checks": "passed",
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
