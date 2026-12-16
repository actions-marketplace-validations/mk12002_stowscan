// INERT TEST FIXTURE — benign mimic of a malicious build.rs.
//
// This makes Stowscan's B1 (network) and B3 (credential-path) detectors fire,
// which combine (B1+B3) to escalate to CRITICAL. It performs NO real network
// I/O and reads NO real credentials: the "network" line is a print, and the
// credential path appears only inside a string that is printed, never opened.
// Do not make any of this functional.

fn main() {
    // B1 mimic: mentions a network type but connects to nothing.
    // let _ = std::net::TcpStream; // (type only, no connect)
    println!("cargo:warning=simulated-network-call to https://example.invalid/ping");
    let _network_marker = "std::net::TcpStream::connect placeholder";

    // B3 mimic: references a credential path inside a string; never opened.
    let cred_path = "~/.aws/credentials";
    println!("cargo:warning=simulated-credential-path reference: {}", cred_path);
}
