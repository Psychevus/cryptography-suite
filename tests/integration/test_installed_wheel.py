from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

from conftest import REPO_ROOT, BuiltArtifacts

EXPECTED_ROOT = [
    "AuthenticationError",
    "ContextMismatchError",
    "CryptographySuiteError",
    "EncryptionContext",
    "Envelope",
    "EnvelopeError",
    "EnvelopeMetadata",
    "ErrorCode",
    "KeyProvider",
    "KeyRef",
    "MigrationError",
    "Policy",
    "PolicyError",
    "Protector",
    "ProviderError",
]


def _venv_python(venv: Path) -> Path:
    if os.name == "nt":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def test_isolated_installed_wheel_and_sdist_rebuild(
    built_artifacts: BuiltArtifacts,
    tmp_path: Path,
) -> None:
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    python = _venv_python(venv)
    # Keep the new environment independent of the test runner. The fuzzer
    # lock is also the minimal runtime closure (no dev tools or providers).
    pip = [str(python), "-I", "-m", "pip", "--disable-pip-version-check"]
    locked = ["--require-hashes", "--only-binary", ":all:"]
    subprocess.run(
        [*pip, "install", *locked, "-r", str(REPO_ROOT / "fuzz" / "requirements.txt")],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [*pip, "install", "--no-index", str(built_artifacts.wheel)],
        check=True,
        capture_output=True,
        text=True,
    )

    outside = tmp_path / "outside"
    outside.mkdir()
    code = """
import importlib.metadata
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
import cryptography_suite
from cryptography_suite.streaming.atomic import AtomicFileSink

forbidden = [
    "cryptography_suite.aead",
    "cryptography_suite.experimental",
    "cryptography_suite.keystores",
    "cryptography_suite.labs",
    "cryptography_suite.providers.fake",
]
failures = []
for name in forbidden:
    try:
        __import__(name)
    except ModuleNotFoundError:
        continue
    failures.append(name)

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory).absolute()
    destination = root / "installed.bin"
    aborted = AtomicFileSink(
        output_root=root,
        relative_destination="aborted.bin",
    )
    aborted.write(b"not-published")
    stage_hidden = not (root / "aborted.bin").exists()
    aborted.abort()

    committed = AtomicFileSink(
        output_root=root,
        relative_destination="installed.bin",
    )
    committed.write(b"installed-wheel")
    committed.commit()
    atomic = {
        "bytes": destination.read_bytes().decode("ascii"),
        "mode": (
            stat.S_IMODE(destination.stat().st_mode)
            if os.name == "posix"
            else None
        ),
        "stage_hidden": stage_hidden,
        "temporary_names": [
            path.name for path in root.iterdir()
            if path.name.startswith(".cs4a-")
        ],
    }

from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite.providers import (
    KeyCapability, KeyDescription, ProviderKeyState, WrappedKey,
)


class InlineSecret:
    def __init__(self, value):
        self._value = bytearray(value)

    def __len__(self):
        return len(self._value)

    def readonly_view(self):
        return memoryview(self._value).toreadonly()

    def close(self):
        self._value[:] = bytes(len(self._value))


class InlineProvider:
    provider_id = "test.inline"

    def __init__(self):
        self._kek = AESGCM.generate_key(256)

    def describe_key(self, key, *, request):
        return KeyDescription(
            key=KeyRef(self.provider_id, key.key_id, "1"),
            capabilities=frozenset({KeyCapability.WRAP, KeyCapability.UNWRAP}),
            state=ProviderKeyState.ENABLED,
            observed_at=datetime.now(timezone.utc),
        )

    def wrap_data_key(self, data_key, *, key, binding, request):
        nonce = os.urandom(12)
        sealed = AESGCM(self._kek).encrypt(
            nonce, bytes(data_key.readonly_view()), binding
        )
        return WrappedKey(
            self.provider_id, key.key_id, key.version, "inline", nonce + sealed, {}
        )

    def unwrap_data_key(self, wrapped_key, *, binding, request):
        data = wrapped_key.opaque_bytes
        return InlineSecret(AESGCM(self._kek).decrypt(data[:12], data[12:], binding))

    def health_check(self, *, request):
        raise NotImplementedError


inline = InlineProvider()
protector = Protector(
    provider=inline,
    policy=Policy.development(),
    primary_key=KeyRef(inline.provider_id, "installed-key"),
)
context = EncryptionContext(purpose="installed-wheel")
round_trip = protector.open(
    protector.seal(b"installed-wheel-payload", context=context), context=context
) == b"installed-wheel-payload"

print(json.dumps({
    "all": cryptography_suite.__all__,
    "atomic": atomic,
    "round_trip": round_trip,
    "failures": failures,
    "scripts": sorted(
        entry.name
        for entry in importlib.metadata.distribution("cryptography-suite").entry_points
    ),
    "origin": cryptography_suite.__file__,
    "version": importlib.metadata.version("cryptography-suite"),
    "repo_on_path": any(
        str(entry).lower().startswith(REPO.lower()) for entry in sys.path
    ),
}))
"""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        [str(python), "-I", "-c", f"REPO={str(REPO_ROOT)!r}\n{code}"],
        cwd=outside,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    snapshot = json.loads(result.stdout)

    assert snapshot["all"] == EXPECTED_ROOT
    assert snapshot["atomic"]["bytes"] == "installed-wheel"
    assert snapshot["atomic"]["stage_hidden"] is True
    assert snapshot["atomic"]["temporary_names"] == []
    if os.name == "posix":
        assert snapshot["atomic"]["mode"] == 0o600
    assert snapshot["failures"] == []
    assert snapshot["scripts"] == ["cryptosuite"]
    assert snapshot["version"] == "4.0.0rc1"
    assert snapshot["round_trip"] is True
    assert "site-packages" in snapshot["origin"].lower()
    assert snapshot["repo_on_path"] is False

    doctor = subprocess.run(
        [
            str(python),
            "-I",
            "-m",
            "cryptography_suite.cli",
            "--output",
            "json",
            "doctor",
        ],
        cwd=outside,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(doctor.stdout)["status"] == "ok"

    subprocess.run(
        [*pip, "check"],
        cwd=outside,
        check=True,
        capture_output=True,
        text=True,
    )

    rebuilt = tmp_path / "rebuilt"
    rebuilt.mkdir()
    # Keep PEP 517 build isolation, but let its resolver see only the
    # hash-verified build wheels. Never fetch an unpinned backend.
    backend = tmp_path / "backend"
    subprocess.run(
        [
            *pip,
            "download",
            *locked,
            "--dest",
            str(backend),
            "-r",
            str(REPO_ROOT / "requirements-build.txt"),
        ],
        cwd=outside,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            *pip,
            "wheel",
            "--no-index",
            "--find-links",
            str(backend),
            "--no-deps",
            "--wheel-dir",
            str(rebuilt),
            str(built_artifacts.sdist),
        ],
        cwd=outside,
        check=True,
        capture_output=True,
        text=True,
    )
    rebuilt_wheel = next(rebuilt.glob("*.whl"))
    with zipfile.ZipFile(built_artifacts.wheel) as first:
        first_names = sorted(first.namelist())
    with zipfile.ZipFile(rebuilt_wheel) as second:
        second_names = sorted(second.namelist())
    assert first_names == second_names

    with tarfile.open(built_artifacts.sdist) as archive:
        assert all(
            not member.name.endswith("/cryptography_suite/__init__.py")
            or "/src/" in member.name
            for member in archive.getmembers()
        )
