# Coverage-guided fuzzing with ClusterFuzzLite (RFC-0036 gate 4). The base
# image is pinned by digest; update it deliberately.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:62215c08c04ea0ecbcde2fce8ec7f841953914a6213d7c424613d94352f06195
COPY . $SRC/cryptography-suite
WORKDIR $SRC/cryptography-suite
COPY .clusterfuzzlite/build.sh $SRC/
