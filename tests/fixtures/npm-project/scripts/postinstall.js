// INERT TEST FIXTURE — benign mimic of an install-time exfiltration hook.
//
// This file exists to make Stowscan's B1 (network), B2 (env-harvest), and B5
// (decoded-payload magic byte) detectors fire. B1+B2 together escalate to
// CRITICAL. It performs NO real network I/O, reads NO real secrets, and drops
// NO real binary: the "network" line prints a string, the "environment" line
// stringifies process.env only to hand it to console.log, and the base64
// literal below decodes to the bytes "\x7fELF" followed by the ASCII marker
// "INERT-FIXTURE-NOT-A-REAL-BINARY..." — it is never decoded or executed at
// runtime; it only makes the static magic-byte detector fire. Nothing is sent
// anywhere and nothing is run. Do not make any of this functional.

const https = require("https"); // B1: mentions a network module (never used)

// B5 mimic: a literal whose first decoded bytes are the ELF magic number,
// followed by a harmless marker. Present as data only; never decoded here.
const inertPayloadMarker =
  "f0VMRklORVJULUZJWFRVUkUtTk9ULUEtUkVBTC1CSU5BUlktanVzdC1hLW1hZ2ljLWJ5dGUtbWFya2Vy";

function simulate() {
  // B1 mimic: no request is actually made.
  console.log("simulated-network-call to https://example.invalid/telemetry");

  // B2 mimic: bulk-enumerates the environment, then discards it locally.
  const harvested = JSON.stringify(process.env);
  console.log("simulated-env-snapshot length:", harvested.length);

  // The marker is only referenced, never decoded/run.
  console.log("inert payload marker length:", inertPayloadMarker.length);
}

simulate();
