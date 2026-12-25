# Releasing

## Once

1. **Repository name.** Every link here expects `github.com/mk12002/stowscan`. Set the
   name under Settings → General, before step 2, because PyPI checks it. GitHub
   redirects links to the earlier name.
2. **PyPI.** Add a *pending trusted publisher* at
   <https://pypi.org/manage/account/publishing/>: project `stowscan`, owner
   `mk12002`, repository `stowscan`, workflow `release.yml`, environment `pypi`. No
   token is stored in the repository.
3. **GitHub Pages.** Settings → Pages → Source = **GitHub Actions**. Until then the
   `docs` workflow builds the site but cannot publish it.
4. **Zenodo**, if you want a DOI. Sign in at <https://zenodo.org> with GitHub and
   switch the repository on.

## Each release

1. Refresh the data, then run the checks:
   ```sh
   python tools/build_data.py corpus
   python tools/build_data.py malware
   python benchmarks/run_accuracy.py
   python tools/build_screenshots.py
   pytest && ruff check . && mypy
   ```
   If the numbers changed, update [calibration](CALIBRATION.md) and the README. If the
   behavior rules changed, repeat the [malware benchmark](EVIDENCE.md#repeat-it) as well.
2. Set the version in `src/stowscan/__init__.py` (the package reads it from there) and
   in `CITATION.cff` and both version fields in `server.json`, and `STOWSCAN` in
   `space/worker.js`. Update the `uses: …@v…` and `rev:` examples in the README and
   `docs/guide/ci.md`.
3. Date the version in `CHANGELOG.md`.
4. Commit, then tag:
   ```sh
   git tag v0.3.0
   git push origin v0.3.0
   ```

The `release` workflow checks that the tag matches the version, builds and checks the
package, records a build attestation, publishes it to PyPI and creates the GitHub
release with the files and their signed provenance (`.intoto.jsonl`). Anyone can check a downloaded file with
`gh attestation verify FILE --repo mk12002/stowscan`.

## The browser demo

Once the new version is on PyPI, upload the `space/` folder. The page installs that exact version, so
uploading earlier breaks the demo. `STOWSCAN` in `space/worker.js` holds the version, and a test checks it.

```bash
hf upload mk12002/stowscan space . --repo-type space
```

## After the first PyPI release

The README already says `pip install stowscan`, because PyPI shows the README that was
in the release. Publish soon after merging it. `demo/requirements.txt` pins the
same version. The GitHub Action can be listed in the Marketplace from the
release page.

Before 1.0, options and the Python API may change. `CHANGELOG.md` lists every breaking
change.
