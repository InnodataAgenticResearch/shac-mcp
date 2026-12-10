#!/bin/bash -eu
# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
SITE_PACKAGES="$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
cp -r "$SRC/shac-mcp/src/shac_mcp" "$SITE_PACKAGES/"
for fuzzer in "$SRC"/shac-mcp/.clusterfuzzlite/fuzz_*.py; do
	compile_python_fuzzer "$fuzzer"
done
