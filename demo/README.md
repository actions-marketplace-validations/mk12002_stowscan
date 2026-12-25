---
title: Stowscan Supply-Chain Scanner
emoji: 📦
colorFrom: green
colorTo: blue
sdk: gradio
sdk_version: 6.34.0
app_file: app.py
pinned: false
license: apache-2.0
---

# Stowscan — interactive demo

An offline, static supply-chain integrity scanner. Paste or upload a
manifest/lockfile (`package.json`, `requirements.txt`, `pyproject.toml`,
`Cargo.toml`, `go.mod`, …) and Stowscan reports known malware, typosquats,
dependency confusion, malicious install-time behavior, and lockfile tampering,
with a score, a findings table, and downloadable JSON / HTML / SARIF reports.

A single file shows only part of what Stowscan does. Installed packages,
auto-run files and lockfile diffs need the command-line tool.

Nothing you submit is executed or sent anywhere: the content is written to a
temporary directory and parsed **statically**, offline.

- **Source & docs:** <https://github.com/mk12002/stowscan>
- **Docs:** <https://github.com/mk12002/stowscan/tree/main/docs>

> The public demo is the static page in [`../space`](../space), which is free to host. This Gradio version is for
> running on your own machine.

## Deploying this Space

This directory is a self-contained Gradio app. To publish it as a Hugging Face
Space:

1. Create a new **Gradio** Space at <https://huggingface.co/new-space> (e.g.
   `mk12002/stowscan`).
2. Push the contents of this `demo/` directory to the Space repo (its root must
   contain `app.py`, `requirements.txt`, and this `README.md` with the YAML
   front-matter above).
3. The Space builds automatically and serves the app.

The front-matter above is the Space configuration Hugging Face reads. `gradio` is
a **demo-only** dependency; the Stowscan package it wraps has zero runtime
dependencies.

## Running locally

```sh
pip install -r requirements.txt
python app.py
```
