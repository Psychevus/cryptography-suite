# Coverage-guided fuzzing with ClusterFuzzLite (RFC-0036 gate 4). The base
# image is pinned by digest; update it deliberately.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:082662bb4b0e1e1335bf1856ee2cfeee2198b1bf6f9314b534495f535f354726
COPY . $SRC/cryptography-suite
WORKDIR $SRC/cryptography-suite
COPY .clusterfuzzlite/build.sh $SRC/
