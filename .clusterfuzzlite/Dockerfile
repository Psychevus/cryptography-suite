# Coverage-guided fuzzing with ClusterFuzzLite (RFC-0036 gate 4). The base
# image is pinned by digest; update it deliberately.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:1acf413501a9ade1fcce38e141845912d816a63c5397a2fa50b279c211ef5151
COPY . $SRC/cryptography-suite
WORKDIR $SRC/cryptography-suite
COPY .clusterfuzzlite/build.sh $SRC/
