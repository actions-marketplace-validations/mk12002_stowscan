"""Stowscan — interactive demo (Hugging Face Space / Gradio).

Paste or upload a manifest/lockfile and Stowscan scans it **offline** and
statically (the file is written to a temp dir and parsed — never executed) and
returns a summary, a findings table, and downloadable JSON/HTML/SARIF reports.

This demo wraps the real `stowscan` package; the scanning core has zero runtime
dependencies. Gradio is a demo-only dependency and lives here, not in the tool.

Run locally:   pip install -r requirements.txt && python app.py
"""

from __future__ import annotations

import html
import tempfile
from pathlib import Path

import gradio as gr

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.emitters import html_emitter, json_emitter, sarif_emitter
from stowscan.emitters.text_emitter import headline

# Filenames Stowscan knows how to parse (the walker's allow-list).
KNOWN_NAMES = [
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "poetry.lock",
    "uv.lock",
    "Pipfile",
    "Pipfile.lock",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    ".npmrc",
    "pnpm-workspace.yaml",
    ".mcp.json",
]

SAMPLE = """{
  "name": "acme-web",
  "version": "1.4.2",
  "dependencies": {
    "express": "^4.18.2",
    "lodash": "^4.17.21",
    "expresz": "^4.18.0",
    "@acme/telemetry": "^1.2.0"
  }
}"""


def run_scan(filename: str, content: str, prefixes: str):
    """Pure scan wrapper — no Gradio types. Returns (summary_md, rows, html_doc,
    json_path, html_path, sarif_path)."""
    if filename not in KNOWN_NAMES:
        msg = (
            f"**Unsupported filename `{filename}`.** Stowscan only parses: "
            + ", ".join(f"`{n}`" for n in KNOWN_NAMES)
        )
        return msg, [], "", None, None, None
    if not content.strip():
        return "**Paste some manifest content, or pick the sample.**", [], "", None, None, None

    workdir = Path(tempfile.mkdtemp(prefix="stowscan-demo-"))
    (workdir / filename).write_text(content, encoding="utf-8")

    internal = tuple(p.strip() for p in prefixes.split(",") if p.strip())
    report = scan(workdir, load_corpus(internal_prefixes=internal), generated_at="DEMO")

    counts = report.priority_counts()
    summary = (
        f"### Score: {headline(report)}\n"
        f"**Ecosystems:** {', '.join(report.ecosystems_scanned) or 'none detected'}  \n"
        f"**Priorities:** P0 {counts['P0']} · P1 {counts['P1']} · "
        f"P2 {counts['P2']} · P3 {counts['P3']}  \n"
        f"**Findings:** {len(report.findings)}"
    )
    if report.gaps:
        summary += "\n\n**Not covered:** " + "; ".join(report.gaps)
    if report.warnings:
        summary += "\n\n**Warnings:** " + "; ".join(report.warnings)

    rows = [
        [
            f.rule_id,
            f.package.name,
            str(f.severity),
            str(f.confidence),
            f.message,
        ]
        for f in report.findings
    ]

    # Write the three reports to temp files for download.
    json_path = workdir / "stowscan-report.json"
    html_path = workdir / "stowscan-report.html"
    sarif_path = workdir / "stowscan-report.sarif"
    json_path.write_text(json_emitter.emit(report), encoding="utf-8", newline="\n")
    html_doc = html_emitter.emit(report)
    html_path.write_text(html_doc, encoding="utf-8", newline="\n")
    sarif_path.write_text(sarif_emitter.emit(report), encoding="utf-8", newline="\n")

    # Render the self-contained HTML report inside a sandboxed iframe.
    iframe = (
        f'<iframe srcdoc="{html.escape(html_doc, quote=True)}" '
        'style="width:100%;height:640px;border:1px solid #ccc;border-radius:8px" '
        'sandbox></iframe>'
    )
    return summary, rows, iframe, str(json_path), str(html_path), str(sarif_path)


def _on_scan(uploaded, pasted, filename, prefixes):
    """Gradio callback: prefer an uploaded file, else the pasted text."""
    if uploaded:
        path = Path(uploaded)
        filename = path.name
        content = path.read_text(encoding="utf-8", errors="replace")
    else:
        content = pasted
    return run_scan(filename, content, prefixes)


with gr.Blocks(title="Stowscan — supply-chain scanner") as demo:
    gr.Markdown(
        "# 📦 Stowscan\n"
        "Offline, static supply-chain integrity scanner — known malware, typosquats, "
        "dependency confusion, malicious install-time behavior, and lockfile tampering across "
        "**npm, PyPI, Go, and Cargo**. Paste or upload a manifest below. Nothing "
        "you submit is executed or sent anywhere; it is parsed statically in a "
        "temp directory.\n\n"
        "[Source & docs → github.com/mk12002/stowscan](https://github.com/mk12002/stowscan)"
    )
    with gr.Row():
        with gr.Column():
            upload = gr.File(label="Upload a manifest/lockfile (optional)", type="filepath")
            paste = gr.Code(label="…or paste content", value=SAMPLE, language="json")
            fname = gr.Dropdown(
                KNOWN_NAMES, value="package.json",
                label="Filename (how Stowscan should interpret pasted content)",
            )
            prefixes = gr.Textbox(
                label="Internal namespace prefixes (optional, comma-separated)",
                placeholder="@acme/, mycorp-",
                value="@acme/",
            )
            scan_btn = gr.Button("Scan", variant="primary")
        with gr.Column():
            summary_out = gr.Markdown()
            findings_out = gr.Dataframe(
                headers=["rule", "package", "severity", "confidence", "message"],
                label="Findings",
                wrap=True,
            )
    report_out = gr.HTML(label="Report")
    with gr.Row():
        json_dl = gr.File(label="JSON")
        html_dl = gr.File(label="HTML")
        sarif_dl = gr.File(label="SARIF")

    scan_btn.click(
        _on_scan,
        inputs=[upload, paste, fname, prefixes],
        outputs=[summary_out, findings_out, report_out, json_dl, html_dl, sarif_dl],
    )

if __name__ == "__main__":
    demo.launch()
