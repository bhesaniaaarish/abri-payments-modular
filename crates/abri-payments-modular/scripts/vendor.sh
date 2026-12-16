#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
# Fills vendor/ for this crate from crates.io, pinned by Cargo.lock. Runs cargo from outside
# the repository so the Abri offline configuration does not apply to the download.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "${TMPDIR:-/tmp}"
cargo vendor --locked --manifest-path "$here/Cargo.toml" "$here/vendor" >/dev/null
echo "vendored into $here/vendor; build with: cd $here && cargo build --offline"
