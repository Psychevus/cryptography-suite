# Coverage-guided fuzzing with ClusterFuzzLite (RFC-0036 gate 4). The base
# image is pinned by digest; update it deliberately.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:1947f3209728b76f2fdc47c51ced3a7655ad4f8fe084130693de7b18548d1a13
COPY . $SRC/cryptography-suite
WORKDIR $SRC/cryptography-suite
COPY .clusterfuzzlite/build.sh $SRC/
