// Runs the released stowscan package in the visitor's browser (Python compiled to WebAssembly).
// This worker downloads Python and the package, and never uploads anything.
// Bump STOWSCAN on each release; tests/test_space.py checks it.
import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const STOWSCAN = "0.3.0";

async function start() {
  const py = await loadPyodide();
  await py.loadPackage("micropip");
  await py.pyimport("micropip").install(`stowscan==${STOWSCAN}`);
  const source = await fetch(new URL("./stowscan_demo.py", import.meta.url));
  if (!source.ok) throw new Error(`stowscan_demo.py: HTTP ${source.status}`);
  py.FS.writeFile("/home/pyodide/stowscan_demo.py", await source.text());
  const demo = py.pyimport("stowscan_demo");
  postMessage({ type: "ready" });
  return demo;
}

const ready = start();
ready.catch((error) => postMessage({ type: "failed", error: String(error) }));

onmessage = async ({ data: { id, text, kind } }) => {
  try {
    postMessage({ type: "result", id, ...JSON.parse((await ready).scan_text(text, kind)) });
  } catch (error) {
    postMessage({ type: "result", id, error: String(error) });
  }
};
