#!/usr/bin/env python3
"""Generate the v3 key-material test vectors with the original v3 code.

RFC-0008 requires vectors "created from independently verified fixtures";
RFC-0034 takes them from the v3 implementation itself, run from git history:

* two ``local-keystore`` directories written by ``LocalKeyStore`` of the
  3.0.0 release (the version published on PyPI) and of the unreleased 3.x
  line at the Phase 1 baseline commit. v3 signs with every signing key it
  stored, which proves the files are the ones v3 uses;
* ``pem-der`` key files written by 3.0.0's ``serialize_private_key``,
  ``serialize_public_key``, and ``utils.to_pem``, each loaded again by
  3.0.0's own loader. v3 never wrote DER, so the DER vectors are the exact
  DER inside those PEM files.

v3 and v4 share the package name, so v3 runs in a subprocess with only its
own tree on ``sys.path``. The tree is extracted from git with an empty
top-level ``__init__.py``, so none of v3's optional dependencies is needed.
Keys are random, so this tool is run once and
``tests/vectors/legacy/v3-key-vectors.json`` records the result.

    python tools/generate_legacy_key_vectors.py
"""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "tests" / "vectors" / "legacy" / "v3-key-vectors.json"
RELEASE = "3.0.0"
BASELINE = "fb8b0f39c4c598adbd8ffb85667acf3f37174b77"
PASSWORD = "correct horse battery staple"

_RUNNER = r"""
import hashlib, json, sys, tempfile, warnings
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519

warnings.simplefilter("ignore")
job = json.load(sys.stdin)
password = job["password"]
release = job["release"]


def fingerprint(key):
    public = key.public_key() if hasattr(key, "private_bytes") else key
    der = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def keystore():
    from cryptography_suite.keystores.local import LocalKeyStore

    directory = Path(tempfile.mkdtemp()) / "keys"
    store = LocalKeyStore(str(directory))
    keys = {
        "ed25519-protected": (
            ed25519.Ed25519PrivateKey.generate(), "release signing", password
        ),
        "ecdsa-p384-unprotected": (
            ec.generate_private_key(ec.SECP384R1()), "api tokens", None
        ),
        "rsa-protected": (
            rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "legacy unwrap",
            password,
        ),
    }
    entries = {}
    for label, (key, name, secret) in keys.items():
        if release:
            key_id = store.add_key(key, name, secret)
            store.sign(key_id, b"probe")
        else:
            key_id = store.add_key(key, name, secret, allow_unencrypted=secret is None)
            store.sign(key_id, b"probe", password=secret)
        entries[label] = {"key_id": key_id, "spki_sha256": fingerprint(key)}
    ecies = x25519.X25519PrivateKey.generate()
    pem = ecies.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode()),
    )
    key_id = store.import_key(pem, {"id": "ecies-recipient", "type": "x25519"})
    entries["x25519-imported"] = {"key_id": key_id, "spki_sha256": fingerprint(ecies)}
    if sorted(store.list_keys()) != sorted(e["key_id"] for e in entries.values()):
        raise SystemExit("v3 does not list the keys it stored")
    files = {
        path.name: path.read_bytes().decode("utf-8")
        for path in sorted(directory.iterdir())
    }
    return {"entries": entries, "files": files}


def key_files():
    from cryptography_suite.asymmetric import (
        load_private_key,
        load_public_key,
        serialize_private_key,
        serialize_public_key,
    )
    from cryptography_suite.utils import from_pem, to_pem

    x = x25519.X25519PrivateKey.generate()
    p = ec.generate_private_key(ec.SECP384R1())
    e = ed25519.Ed25519PrivateKey.generate()
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    made = [
        ("x25519-private-encrypted", "serialize_private_key", x, True, True,
         serialize_private_key(x, password)),
        ("p384-private-encrypted", "serialize_private_key", p, True, True,
         serialize_private_key(p, password)),
        ("ed25519-private-encrypted", "serialize_private_key", e, True, True,
         serialize_private_key(e, password)),
        ("rsa-private-encrypted", "serialize_private_key", r, True, True,
         serialize_private_key(r, password)),
        ("x25519-public", "serialize_public_key", x, False, False,
         serialize_public_key(x.public_key())),
        ("p384-public", "serialize_public_key", p, False, False,
         serialize_public_key(p.public_key())),
        ("x25519-private-unencrypted", "utils.to_pem", x, True, False,
         to_pem(x).encode()),
    ]
    out = []
    for name, writer, key, private, encrypted, data in made:
        if encrypted:
            loaded = load_private_key(data, password)
        elif private:
            loaded = from_pem(data.decode())
        else:
            loaded = load_public_key(data)
        if fingerprint(loaded) != fingerprint(key):
            raise SystemExit(f"v3 did not load {name} back")
        out.append({
            "name": name,
            "writer": writer,
            "private": private,
            "encrypted": encrypted,
            "spki_sha256": fingerprint(key),
            "pem": data.decode("ascii"),
        })
    return out


result = {"keystore": keystore()}
if release:
    result["key_files"] = key_files()
print(json.dumps(result))
"""


def _tree(ref: str, into: Path) -> Path:
    """Extract v3's package at ``ref`` with an empty top-level module."""
    archive = subprocess.run(
        ["git", "archive", "--format=tar", ref, "cryptography_suite"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    target = into / ref[:12]
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(target, filter="data")
    (target / "cryptography_suite" / "__init__.py").write_text("", encoding="utf-8")
    return target


def _run(tree: Path, *, release: bool) -> dict[str, Any]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("CRYPTOSUITE_", "PYTHON"))
    }
    # Both v3 lines accept unencrypted keys with a warning in this mode.
    environment["CRYPTOSUITE_STRICT_KEYS"] = "warn"
    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); exec(sys.argv[2])",
            str(tree),
            _RUNNER,
        ],
        input=json.dumps({"password": PASSWORD, "release": release}),
        capture_output=True,
        text=True,
        env=environment,
        check=True,
        timeout=600,
    )
    result: dict[str, Any] = json.loads(completed.stdout)
    return result


def _der(pem: str) -> str:
    """The DER inside a one-block PEM file, as hex."""
    body = "".join(line for line in pem.splitlines() if not line.startswith("-----"))
    return base64.b64decode(body, validate=True).hex()


def main() -> int:
    with tempfile.TemporaryDirectory() as scratch:
        release = _run(_tree(RELEASE, Path(scratch)), release=True)
        baseline = _run(_tree(BASELINE, Path(scratch)), release=False)
    key_files = [
        {**item, "encoding": "pem", "provenance": f"{RELEASE}: {item['writer']}"}
        for item in release["key_files"]
    ]
    for item in list(key_files):
        if item["name"].startswith("x25519-"):
            key_files.append(
                {
                    **{k: v for k, v in item.items() if k != "pem"},
                    "name": item["name"] + "-der",
                    "encoding": "der",
                    "der": _der(item["pem"]),
                    "provenance": f"constructed: the DER of {RELEASE}'s "
                    f"{item['writer']} output",
                }
            )
    document = {
        "schema": "cs-legacy-key-vectors/1",
        "password": PASSWORD,
        "keystores": [
            {
                "provenance": f"{RELEASE}: keystores/local.py LocalKeyStore",
                **release["keystore"],
            },
            {
                "provenance": f"{BASELINE}: keystores/local.py LocalKeyStore",
                **baseline["keystore"],
            },
        ],
        "key_files": key_files,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(document, indent=1) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        f"Wrote 2 keystores and {len(key_files)} key files to "
        f"{OUTPUT.relative_to(ROOT)}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
