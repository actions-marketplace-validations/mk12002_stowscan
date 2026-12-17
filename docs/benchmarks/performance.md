# Performance

A scan uses no network, so its time depends only on the processor and the disk.

Measured with Python 3.11 on a Windows desktop, after loading the package lists once:

| Workload | Time |
|---|---|
| Small project, one manifest | about 5 ms |
| npm fixture: manifest, lockfile and install script | about 8 ms |
| Lockfile with 5,000 packages | about 0.6 s |
| Manifest with 1,000 declared packages | about 0.13 s |
| 1,594 installed npm packages, scripts and main files included | about 9 s, or up to a minute the first time while the disk is read |

The bundled lists hold 28,029 popular names and 52,209 known-malicious names.

Time grows with the number of packages. Typosquat checks do not compare each name
with every popular one. They look it up in an index of the popular names with letters
removed, so a longer list costs little.

```sh
python benchmarks/run_performance.py
```

The script covers the first four rows. Accuracy is measured separately, in
[calibration](../CALIBRATION.md).
