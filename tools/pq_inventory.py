"""Inventory explicitly supplied local v4 envelopes without private keys.

Run python -m tools.pq_inventory --demo. Observations from file headers are
unauthenticated, even when the algorithm names are familiar. This source-tree
tool does not edit inputs, follow a directory tree or make a network request.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography_suite import CryptographySuiteError, Policy, Protector
from cryptography_suite.audit.chain import HybridSigningKey
from cryptography_suite.envelope import codec
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers.hpke import DEFAULT_PROVIDER_ID, HpkeRecipientProvider
from tools import pq_migration as lab

MAX_FILES = 32
MAX_BYTES = 16 * 1024 * 1024
HISTORY = ("unknown", "shared-classical", "exposure-reported", "reviewed")
CONTENT = ("AES-256-GCM", "HKDF-SHA-512")
# Only known identifiers become public output. Never export vendor text,
# filenames, key references, tenant information or ciphertext fingerprints.
SUITES = {
    "cs4-hpke-x25519-hkdf-sha256-aes-256-gcm": ("X25519", "HKDF-SHA-256"),
    "cs4-hpke-p384-hkdf-sha384-aes-256-gcm": ("P-384", "HKDF-SHA-384"),
    "cs4-hpke-mlkem768-x25519-hkdf-sha256-aes-256-gcm": (
        "ML-KEM-768",
        "X25519",
        "HKDF-SHA-256",
    ),
    "cs4-hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm": (
        "ML-KEM-1024",
        "P-384",
        "HKDF-SHA-384",
    ),
}
PRIMITIVES = {
    "AES-256-GCM": "ae",
    "HKDF-SHA-512": "kdf",
    "HKDF-SHA-384": "kdf",
    "HKDF-SHA-256": "kdf",
    "X25519": "key-agree",
    "P-384": "key-agree",
    "ML-KEM-768": "kem",
    "ML-KEM-1024": "kem",
}


@dataclass(frozen=True)
class Scenario:
    """Owner assumptions in years. Horizon is a scenario, not a forecast."""

    lifetime: int
    migration: int
    horizon: int
    fixed_expiry: bool = False

    def __post_init__(self) -> None:
        if (
            not all(
                type(x) is int and 0 <= x <= 500
                for x in (self.lifetime, self.migration, self.horizon)
            )
            or self.horizon == 0
        ):
            raise ValueError("invalid planning assumptions")

    @property
    def overlap(self) -> bool:
        return (
            self.lifetime + (0 if self.fixed_expiry else self.migration) >= self.horizon
        )


def _ref(algorithm: str) -> str:
    return "algorithm:" + algorithm.lower()


def inventory(data: bytes, history: str, scenario: Scenario) -> dict[str, Any]:
    """Describe the declared paths. Never authorize a migration with this result."""
    if (
        history not in HISTORY
        or type(data) is not bytes
        or not 0 < len(data) <= MAX_BYTES
    ):
        raise ValueError("unrecognized history or size")
    policy = Policy()
    # Full structural walk first. The public view omits wrapping algorithms.
    metadata = inspect_envelope(data, policy=policy)
    if metadata.algorithm_suite != "CS4-AES256GCM-HKDF-SHA512-COMMIT":
        raise ValueError("unsupported content suite")
    prefix = codec.read_prefix(
        codec.ByteSource(data),
        codec.ParseLimits(
            max_header_bytes=policy.max_header_bytes,
            max_recipients=policy.max_recipients,
            max_recipient_entry_bytes=policy.max_recipient_entry_bytes,
            max_chunk_size=policy.max_chunk_size,
            max_plaintext_bytes=policy.max_plaintext_bytes,
        ),
    )
    if not prefix.recipients or len(metadata.recipients) != len(prefix.recipients):
        raise ValueError("incomplete recipient list")
    paths = []
    reasons = []
    for recipient in prefix.recipients:
        alg = recipient.wrapping_algorithm
        if (
            recipient.provider_id not in {DEFAULT_PROVIDER_ID, lab.PROVIDER}
            or alg not in SUITES
        ):
            kind = "unknown"
            parts: tuple[str, ...] = ()
        else:
            approved = lab.STRICT.approved_wrapping_algorithms
            if not approved:
                raise ValueError("missing hybrid allowlist")
            kind = "hybrid" if alg in approved else "classical"
            parts = SUITES[alg]
        if kind != "hybrid":
            reasons.append(kind + "-path")
        paths.append({"kind": kind, "algorithm_refs": [_ref(name) for name in parts]})
    if history != "reviewed":
        reasons.append("history-" + history)
    if history == "exposure-reported":
        action = "incident-review"
    elif history == "shared-classical" or "classical-path" in reasons:
        action = "fresh-key-migration"
    elif reasons:
        action = "investigate"
    else:
        action = "verify-privately"
    return {
        "authentication": "not-verified",
        "history": history,
        "content_refs": [_ref(name) for name in CONTENT],
        "paths": paths,
        "structural_policy": "hold" if reasons else "candidate",
        "reasons": sorted(set(reasons)),
        "action": action,
        "planning_window_overlap": scenario.overlap,
    }


def demo(scenario: Scenario) -> list[dict[str, Any]]:
    """Construct and independently reopen controlled synthetic records."""
    plan, keys, ctx, source = lab.fixture(4096)
    p = HpkeRecipientProvider(provider_id=lab.PROVIDER)
    p.add_identity("legacy", keys.old)
    p.add_identity("primary", keys.primary)
    mixed = Protector(
        provider=p,
        policy=Policy(),
        primary_key=plan.primary,
        additional_keys=[plan.old],
    )
    escrow = bytes(mixed.seal(bytes(4096), context=ctx))
    rotated = bytes(mixed.rewrap(source, destination_key=plan.primary))
    signer = HybridSigningKey.generate()
    target, signature = lab.migrate(plan, keys, ctx, source, signer)
    lab.verify_receipt(plan, target, signature, signer.public_key())
    lab.verify_migration(plan, keys, ctx, source, target)
    return [
        {"case": name, **inventory(data, history, scenario)}
        for name, data, history in (
            ("mixed", escrow, "unknown"),
            ("rewrap", rotated, "shared-classical"),
            ("fresh-key", target, "reviewed"),
        )
    ]


def cbom(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Emit only public algorithm inventory. Decisions stay in the sidecar."""
    refs = {ref for r in records for ref in r["content_refs"]}
    for record in records:
        for path in record["paths"]:
            refs.update(path["algorithm_refs"])
    components = [
        {
            "type": "cryptographic-asset",
            "bom-ref": _ref(name),
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": kind},
            },
        }
        for name, kind in sorted(PRIMITIVES.items())
        if _ref(name) in refs
    ]
    if len(components) != len(refs):
        raise ValueError("dangling algorithm reference")
    unknown = sum(path["kind"] == "unknown" for r in records for path in r["paths"])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
        "properties": [
            {
                "name": "cryptography-suite:evidence",
                "value": "unauthenticated-envelope-declarations",
            },
            {"name": "cryptography-suite:unknown-paths", "value": str(unknown)},
        ],
    }


def read_local(path: Path) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        raise ValueError("expected bounded regular file")
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="*")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--history", choices=HISTORY, default="unknown")
    parser.add_argument(
        "--years", type=int, nargs=3, metavar=("LIFE", "MIGRATE", "HORIZON")
    )
    parser.add_argument("--fixed-expiry", action="store_true")
    parser.add_argument("--format", choices=("report", "cbom"), default="report")
    parser.add_argument(
        "--gate",
        action="store_true",
        help="exit 1 for any unresolved structural path or history",
    )
    args = parser.parse_args(argv)
    if args.demo == bool(args.files) or len(args.files) > MAX_FILES:
        parser.error("choose --demo or 1 to 32 explicitly authorized envelope files")
    if args.demo and args.history != "unknown":
        parser.error("demo histories are fixed")
    if not args.demo and args.years is None:
        parser.error("supply --years LIFE MIGRATE HORIZON for file inventory")
    try:
        life, migrate, horizon = args.years or (10, 2, 12)
        scenario = Scenario(life, migrate, horizon, args.fixed_expiry)
        records = (
            demo(scenario)
            if args.demo
            else [
                {"index": idx, **inventory(read_local(path), args.history, scenario)}
                for idx, path in enumerate(args.files, 1)
            ]
        )
        bom = cbom(records)
        if args.format == "cbom":
            output = bom
        else:
            output = {
                "schema": "cs4-inventory-1",
                "source": "synthetic" if args.demo else "local",
                "years": {
                    "life": life,
                    "migration": migrate,
                    "horizon": horizon,
                    "fixed_expiry": args.fixed_expiry,
                },
                "cbom_sha256": hashlib.sha256(
                    json.dumps(bom, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest(),
                "records": records,
                "release_authorized": False,
            }
    except (OSError, ValueError, TypeError, CryptographySuiteError):
        print(
            "Inspection refused. Check every input, history and planning assumption.",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(output, indent=2, sort_keys=True))
    return int(args.gate and any(r["structural_policy"] == "hold" for r in records))


if __name__ == "__main__":
    raise SystemExit(main())
