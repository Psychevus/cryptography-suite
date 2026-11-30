"""Write each fuzzer's seed corpus as ``<fuzzer>_seed_corpus.zip``.

Run by ``.clusterfuzzlite/build.sh`` with ``$OUT`` as the argument. The
seeds are made with the harnesses' fixed keys, so valid inputs reach past
the parsers into authentication and decryption.
"""

from __future__ import annotations

import hashlib
import runpy
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    out = Path(sys.argv[1])
    for harness in sorted(HERE.glob("fuzz_*.py")):
        seeds = runpy.run_path(str(harness))["seeds"]()
        with zipfile.ZipFile(out / f"{harness.stem}_seed_corpus.zip", "w") as corpus:
            for seed in seeds:
                corpus.writestr(hashlib.sha256(seed).hexdigest(), seed)
        print(f"{harness.stem}: {len(seeds)} seeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
