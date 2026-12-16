# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Render the white paper to HTML with the illustrated white paper's stylesheet."""
import re, subprocess, sys

md_path, explainer_path, out_path = sys.argv[1:4]
md = open(md_path, encoding="utf-8").read()
# The page header carries the document control block and the companion link itself.
md = re.sub(r"\*\*White paper,.*?\n\nThe illustrated white paper.*?\n", "", md, count=1, flags=re.S)
repo = "https://github.com/bhesaniaaarish/abri-payments-modular/blob/main/crates/abri-payments-modular/docs/"
md = re.sub(r"\]\(([A-Z-]+\.md)\)", lambda m: "](" + repo + m.group(1) + ")", md)
body = subprocess.run(["pandoc", "-f", "gfm", "-t", "html5"], input=md, capture_output=True, text=True, check=True).stdout
src = open(explainer_path, encoding="utf-8").read()
css = src[src.index("<style>"):src.index("</style>") + 8]
page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>abri-payments-modular white paper, full text</title>
<meta name="description" content="White paper of abri-payments-modular: design principles, setting, goals, algorithms, envelope, switch modes, source of trust, algorithm agility, replay, security argument, limits and measured cost.">
<meta name="author" content="Aarish Bhesania">
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Aarish Bhesania -->
<!-- Generated from crates/abri-payments-modular/docs/WHITEPAPER.md by scripts/whitepaper-html.sh -->
{css}
<style>
.paper{{max-width:900px;margin:0 auto;padding:30px 0 60px}}
.paper h2{{margin-top:44px;padding-top:10px;border-top:1px solid var(--rim2)}}
.paper h3{{margin-top:26px}}
.paper p,.paper li{{color:var(--body)}}
.paper table{{margin:14px 0;border:1px solid var(--rim);border-radius:14px;display:block;overflow-x:auto}}
.paper pre{{margin:14px 0}}
.paper code{{font-family:var(--mono);font-size:.88em;color:#bfe9ff;background:rgba(95,212,245,.08);padding:1px 6px;border-radius:6px}}
.paper pre code{{background:none;padding:0;color:#d4d4d4}}
.paper strong{{color:var(--ink)}}
.paper h1{{font-size:clamp(30px,4.4vw,48px)}}
</style>
</head>
<body>
<nav class="top"><div class="wrap">
  <b>abri-payments-modular</b>
  <a href="index.html">White paper</a><a href="whitepaper.html">Full text</a>
  <a href="https://github.com/bhesaniaaarish/abri-payments-modular">Repository</a>
  <a href="https://bhesaniaaarish.github.io/abri/whitepaper.html">Abri white paper</a><a href="https://github.com/bhesaniaaarish/abri">Abri</a>
</div></nav>
<div class="wrap"><article class="paper">
<span class="kicker"><i></i>White paper, full text · version 0.1.0 · 16 December 2026</span>
<div class="glass doc-control">
  <div><small>Author</small><span>Aarish Bhesania</span></div>
  <div><small>Licence</small><span>Apache-2.0</span></div>
  <div><small>Status</small><span>Reference implementation, not audited</span></div>
</div>
<div class="glass pad callout cyan" style="margin-top:18px"><b>Illustrated white paper.</b> The <a href="index.html">illustrated white paper</a> shows the same design with diagrams: the message path, the envelope layout, the break-day timeline and the measured cost per profile. The design extends <a href="https://bhesaniaaarish.github.io/abri/whitepaper.html">the Abri white paper</a>.</div>
{body}
</article></div>
<footer><div class="wrap">abri-payments-modular 0.1.0 white paper · a fork of <a href="https://github.com/bhesaniaaarish/abri">Abri</a> by Aarish Bhesania (<a href="https://bhesaniaaarish.github.io/abri/whitepaper.html">Abri white paper</a>) · Apache-2.0</div></footer>
</body>
</html>
"""
open(out_path, "w", encoding="utf-8").write(page)
print("wrote", out_path)
