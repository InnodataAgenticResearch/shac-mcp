# trivy:ignore:AVD-DS-0002 - OSS-Fuzz base-builder-python requires root to compile fuzzers into /out
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:cf91ac02d2834df5c3d83f6bd90df052603a8bdbb3520702851eecad26d0c7b5
COPY . $SRC/shac-mcp
WORKDIR $SRC/shac-mcp
COPY .clusterfuzzlite/build.sh $SRC/
