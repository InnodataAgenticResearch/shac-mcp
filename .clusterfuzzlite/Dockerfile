# trivy:ignore:AVD-DS-0002 - OSS-Fuzz base-builder-python requires root to compile fuzzers into /out
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:5867ba493a4b12fc96938a23633fdd347fe06693468abc5f16b5670afe358f3d
COPY . $SRC/shac-mcp
WORKDIR $SRC/shac-mcp
COPY .clusterfuzzlite/build.sh $SRC/
