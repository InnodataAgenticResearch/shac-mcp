# trivy:ignore:AVD-DS-0002 - OSS-Fuzz base-builder-python requires root to compile fuzzers into /out
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:a90e015e403ee65634d35172325978698c2547af67d04d1dc2fd92b621da8059
COPY . $SRC/shac-mcp
WORKDIR $SRC/shac-mcp
COPY .clusterfuzzlite/build.sh $SRC/
