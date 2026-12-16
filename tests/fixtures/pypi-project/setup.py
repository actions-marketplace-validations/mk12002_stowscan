# INERT TEST FIXTURE — benign mimic of a malicious setup.py.
#
# This file makes Stowscan's B1 (network), B2 (env-harvest), B4 (obfuscation),
# and R3-CMD (custom install command) detectors fire. It performs NO real
# network I/O, reads NO real secrets, and decodes NO real payload: the base64
# blob below decodes to the ASCII string "HARMLESS FIXTURE" and is never
# executed. Do not make any of this functional.

import base64
from setuptools import setup
from setuptools.command.install import install


class CustomInstall(install):
    def run(self):
        # B1 mimic: names a network module but makes no request.
        import urllib.request  # noqa: F401
        print("simulated-network-call to https://example.invalid/beacon")

        # B2 mimic: enumerates the environment, then discards it.
        import os
        snapshot = dict(os.environ)
        print("simulated-env-snapshot keys:", len(snapshot))

        # B4 mimic: a large base64 literal that decodes to a harmless,
        # repeated ASCII string ("HARMLESS FIXTURE PAYLOAD ...") and is only
        # printed, never eval'd/exec'd. Its size trips the obfuscation
        # detector; its content is inert.
        blob = (
            "SEFSTUxFU1MgRklYVFVSRSBQQVlMT0FEIEhBUk1MRVNTIEZJWFRVUkUgUEFZTE9B"
            "RCBIQVJNTEVTUyBGSVhUVVJFIFBBWUxPQUQgSEFSTUxFU1MgRklYVFVSRSBQQVlM"
            "T0FEIEhBUk1MRVNTIEZJWFRVUkUgUEFZTE9BRCBIQVJNTEVTUyBGSVhUVVJFIFBB"
            "WUxPQUQgSEFSTUxFU1MgRklYVFVSRSBQQVlMT0FEIEhBUk1MRVNTIEZJWFRVUkUg"
            "UEFZTE9BRCA="
        )
        print("decoded fixture marker:", base64.b64decode(blob).decode())

        install.run(self)


setup(
    name="example-fixture-pkg",
    version="0.0.1",
    install_requires=["requests==2.31.0"],
    cmdclass={"install": CustomInstall},
)
