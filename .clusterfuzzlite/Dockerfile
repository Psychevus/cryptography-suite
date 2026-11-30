# Coverage-guided fuzzing with ClusterFuzzLite (RFC-0036 gate 4). The base
# image is pinned by digest; update it deliberately.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:555fd42d9373f7ca4b3dcc1f2f7c7e38b77c614ebe34a127967e08d83d7f6fae
COPY . $SRC/cryptography-suite
WORKDIR $SRC/cryptography-suite
COPY .clusterfuzzlite/build.sh $SRC/
