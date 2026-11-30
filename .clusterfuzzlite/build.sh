#!/bin/bash -eu
# Builds one fuzzer per fuzz/fuzz_*.py and its seed corpus (RFC-0036 gate 4).

# Runtime dependencies pinned by hash; the package itself without them.
python3 -m pip install --require-hashes --only-binary :all: -r fuzz/requirements.txt
python3 -m pip install --no-deps .

for fuzzer in fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done

python3 fuzz/seeds.py "$OUT"
