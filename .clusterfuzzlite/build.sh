#!/bin/bash -eu
# Builds one fuzzer per fuzz/fuzz_*.py and its seed corpus (RFC-0036 gate 4).

# Runtime dependencies pinned by hash.
python3 -m pip install --require-hashes --only-binary :all: -r fuzz/requirements.txt

# The package itself, from a wheel built by the hashed build backend in its
# own environment (the fuzzing toolchain's packages stay as the image has
# them), then installed without dependencies.
python3 -m venv /tmp/build-env
/tmp/build-env/bin/python -m pip install --require-hashes --only-binary :all: -r requirements-build.txt
/tmp/build-env/bin/python -m build --wheel --no-isolation --outdir /tmp/wheel .
python3 -m pip install --no-deps /tmp/wheel/*.whl

for fuzzer in fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done

python3 fuzz/seeds.py "$OUT"
