#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
# Renders docs/WHITEPAPER.md into docs/payments/whitepaper.html at the repository root, in the
# style of the explainer page. Needs pandoc and python3. Run after any change to the white paper.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$here/../.." && pwd)
python3 -I "$here/scripts/whitepaper_html.py" "$here/docs/WHITEPAPER.md" "$root/docs/payments/index.html" "$root/docs/payments/whitepaper.html"
