---
title: Stowscan - supply-chain scanner
emoji: 📦
colorFrom: indigo
colorTo: gray
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
short_description: Check a dependency file for malware, in your browser.
tags:
  - security
  - supply-chain
  - npm
  - pypi
  - static-analysis
---

# Stowscan

Paste a manifest or lockfile from npm, PyPI, Go or Cargo. Stowscan reports known malware, look-alike names,
install scripts that run code, and tampered entries.

This Space runs the released [`stowscan`](https://pypi.org/project/stowscan/) package inside your browser.
The page downloads Python and the package, but **your file is never uploaded**.

One file shows only part of what it checks. For installed packages, files that run code when you open a folder,
and pull-request checks, use the full tool:

```bash
pip install stowscan
stowscan scan .
```

[Source](https://github.com/mk12002/stowscan) · [Docs](https://mk12002.github.io/stowscan/) · Apache-2.0
