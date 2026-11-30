"""The fuzz harnesses run, and their seeds and simple mutations pass.

ClusterFuzzLite runs ``fuzz/fuzz_*.py`` under atheris on Linux only
(RFC-0036 gate 4). Running each harness here, without atheris, keeps the
harnesses working on every platform and every pull request: a harness that
raises on its own seeds would make the fuzzer report a false crash.
"""

from __future__ import annotations

import runpy
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
HARNESSES = sorted((ROOT / "fuzz").glob("fuzz_*.py"))


def test_every_harness_is_listed() -> None:
    assert [path.stem for path in HARNESSES] == [
        "fuzz_audit_chain",
        "fuzz_cbor",
        "fuzz_cose",
        "fuzz_documents",
        "fuzz_envelope",
        "fuzz_keys",
        "fuzz_legacy_files",
    ]


def _mutations(seed: bytes) -> list[bytes]:
    out = [b"", b"\x00", b"\xff" * 64, seed[: len(seed) // 2], seed + b"\x00"]
    for position in range(0, len(seed), max(1, len(seed) // 24)):
        flipped = bytearray(seed)
        flipped[position] ^= 0x41
        out.append(bytes(flipped))
    return out


@pytest.mark.parametrize("harness", HARNESSES, ids=lambda path: path.stem)
def test_harness_accepts_its_seeds_and_their_mutations(harness: Path) -> None:
    module: dict[str, Any] = runpy.run_path(str(harness))
    seeds: list[bytes] = module["seeds"]()
    assert seeds and all(isinstance(seed, bytes) for seed in seeds)
    for seed in seeds:
        for data in [seed, *_mutations(seed)]:
            module["test_one_input"](data)


def test_seed_corpora_are_written_for_every_harness(tmp_path: Path) -> None:
    seeds: dict[str, Any] = runpy.run_path(
        str(ROOT / "fuzz" / "seeds.py"), run_name="not_main"
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("sys.argv", ["seeds.py", str(tmp_path)])
        assert seeds["main"]() == 0
    for harness in HARNESSES:
        with zipfile.ZipFile(tmp_path / f"{harness.stem}_seed_corpus.zip") as corpus:
            assert corpus.namelist()
