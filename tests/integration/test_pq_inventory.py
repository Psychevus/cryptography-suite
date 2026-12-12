"""A recognized declaration never authorizes decrypting or replacing an object."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cryptography_suite import Policy, Protector
from cryptography_suite.audit.chain import HybridSigningKey
from cryptography_suite.providers.hpke import HpkeRecipientProvider
from tools import pq_inventory as inventory
from tools import pq_migration as lab

SCENARIO = inventory.Scenario(10, 2, 12)


def test_same_current_hybrid_profile_does_not_erase_history() -> None:
    mixed, rewrap, fresh = inventory.demo(SCENARIO)
    assert sorted(p["kind"] for p in mixed["paths"]) == ["classical", "hybrid"]
    assert rewrap["paths"][0]["kind"] == "hybrid"
    assert rewrap["reasons"] == ["history-shared-classical"]
    for row in (mixed, rewrap):
        assert row["action"] == "fresh-key-migration"
        assert row["structural_policy"] == "hold"
    assert len(fresh["paths"]) == 2 and all(
        p["kind"] == "hybrid" for p in fresh["paths"]
    )
    assert fresh["action"] == "verify-privately"
    assert all(r["authentication"] == "not-verified" for r in (mixed, rewrap, fresh))


def test_known_label_under_other_provider_is_unresolved_and_redacted() -> None:
    _, keys, ctx, _ = lab.fixture(3)
    p = HpkeRecipientProvider(provider_id="sensitive.provider")
    key = p.add_identity("sensitive-object", keys.primary)
    data = bytes(
        Protector(provider=p, primary_key=key, policy=Policy()).seal(
            b"private", context=ctx
        )
    )
    row = inventory.inventory(data, "reviewed", SCENARIO)
    assert row["structural_policy"] == "hold"
    assert row["paths"] == [{"kind": "unknown", "algorithm_refs": []}]
    assert row["action"] == "investigate"
    bom = inventory.cbom([row])
    assert bom["properties"][1]["value"] == "1"
    assert "sensitive" not in json.dumps([row, bom])
    exposed = inventory.inventory(data, "exposure-reported", SCENARIO)
    assert exposed["action"] == "incident-review"


def test_planning_scenarios_do_not_double_count() -> None:
    assert SCENARIO.overlap
    assert not inventory.Scenario(10, 2, 12, True).overlap
    assert not inventory.Scenario(10, 2, 13).overlap
    for args in ((1, 1, 0), (-1, 1, 5), (2, 501, 2)):
        with pytest.raises(ValueError):
            inventory.Scenario(*args)


def test_cbom_links_and_deterministic_canonical_digest(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert inventory.main(["--demo", "--gate"]) == 1
    first = json.loads(capsys.readouterr().out)
    assert first["release_authorized"] is False
    assert inventory.main(["--demo", "--format", "cbom"]) == 0
    bom = json.loads(capsys.readouterr().out)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert {c["type"] for c in bom["components"]} == {"cryptographic-asset"}
    assert {c["name"] for c in bom["components"]} == set(inventory.PRIMITIVES)
    refs = {c["bom-ref"] for c in bom["components"]}
    assert len(refs) == len(bom["components"])
    for row in first["records"]:
        assert set(row["content_refs"]) <= refs
        assert all(set(p["algorithm_refs"]) <= refs for p in row["paths"])
    digest = hashlib.sha256(
        json.dumps(bom, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert first["cbom_sha256"] == digest
    first["records"][0]["content_refs"].append("dangling")
    with pytest.raises(ValueError, match="dangling"):
        inventory.cbom(first["records"])


def test_explicit_local_files_are_not_changed_or_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan, keys, ctx, source = lab.fixture(32)
    target, _ = lab.migrate(plan, keys, ctx, source, HybridSigningKey.generate())
    first = tmp_path / "private-account"
    first.write_bytes(target)
    args = ["--gate", "--years", "10", "2", "12", str(first)]
    assert inventory.main(args) == 1
    result = capsys.readouterr().out
    assert "private-account" not in result
    assert json.loads(result)["records"][0]["reasons"] == ["history-unknown"]
    assert inventory.main([*args, "--history", "reviewed"]) == 0
    assert (
        json.loads(capsys.readouterr().out)["records"][0]["authentication"]
        == "not-verified"
    )
    bad = tmp_path / "private-rejected"
    for data in (b"", source[:-1], source + b"x", b"unknown"):
        bad.write_bytes(data)
        assert inventory.main([*args, str(bad)]) == 2
        output = capsys.readouterr()
        assert not output.out and "private" not in output.err
    assert first.read_bytes() == target
    with pytest.raises(ValueError):
        inventory.read_local(tmp_path)
    with bad.open("wb") as stream:
        stream.truncate(inventory.MAX_BYTES + 1)
    with pytest.raises(ValueError):
        inventory.read_local(bad)


def test_cli_refuses_ambiguous_evidence() -> None:
    for args in (
        [],
        ["file"],
        ["--demo", "file"],
        ["--demo", "--history", "reviewed"],
        ["file"] * 33,
    ):
        with pytest.raises(SystemExit) as exc:
            inventory.main(args)
        assert exc.value.code == 2
