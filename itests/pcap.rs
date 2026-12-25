//! End-to-end checks of the `pcap` extractor (chunk C3) on small synthetic captures:
//! the program's wiring that the acceptance suite does not reach (scan against strip,
//! the known-value rule across a capture and a text file, the extraction limit, the
//! report and manifest records, and the hostname detector turned off).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_piiscrub-rs")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap()
}

// ---------------------------------------------------------------- capture builders

fn dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

/// A DNS query for `names`, each of type A.
fn dns_query(names: &[&str]) -> Vec<u8> {
    let mut m = vec![0, 9, 1, 0, 0, names.len() as u8, 0, 0, 0, 0, 0, 0];
    for n in names {
        m.extend(dns_name(n));
        m.extend([0, 1, 0, 1]);
    }
    m
}

/// Ethernet, IPv4 and UDP around `payload`.
fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0xb2, 0x02, 0, 0, 0, 0, 0xa1, 0x08, 0x00];
    let total = (20 + 8 + payload.len()) as u16;
    f.extend([0x45, 0]);
    f.extend(total.to_be_bytes());
    f.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
    f.extend(src);
    f.extend(dst);
    f.extend(sport.to_be_bytes());
    f.extend(dport.to_be_bytes());
    f.extend(((8 + payload.len()) as u16).to_be_bytes());
    f.extend([0, 0]);
    f.extend(payload);
    f
}

/// A classic little-endian capture, microsecond times, Ethernet.
fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2c3d4u32.to_le_bytes());
    out.extend([2, 0, 4, 0]);
    for v in [0u32, 0, 65535, 1] {
        out.extend(v.to_le_bytes());
    }
    for (i, f) in frames.iter().enumerate() {
        for v in [
            1_700_000_000 + i as u32,
            250_000,
            f.len() as u32,
            f.len() as u32,
        ] {
            out.extend(v.to_le_bytes());
        }
        out.extend(f);
    }
    out
}

const A: [u8; 4] = [10, 20, 30, 40];
const B: [u8; 4] = [10, 20, 30, 41];

#[test]
fn a_capture_becomes_a_derivative_with_its_records() {
    let d = scratch("pcap_records");
    let src = d.join("src");
    let q = dns_query(&["files7.example.com"]);
    let pay = b"\x00\x01GET /x HTTP/1.1 from 10.20.30.40 mail ops@example.org\x00";
    write(
        &src.join("cap.pcap"),
        &pcap(&[
            udp_frame(A, B, 40000, 53, &q),
            udp_frame(A, B, 40001, 9, pay),
        ]),
    );
    let scan = run(&["scan", s(&src), "--no-progress"]);
    assert_eq!(scan.status.code(), Some(0));
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    // scan runs the extractor without writing, so its counts are strip's (spec 9.1)
    assert_eq!(json(&scan)["would_replace"], json(&r)["replacements"]);
    assert_eq!(json(&scan)["files_total"], 1);
    let text = fs::read_to_string(out.join("cap.pcap.txt")).unwrap();
    assert_eq!(
        text,
        "# packet 1 ts=2023-11-14T22:13:20.250000+00:00 caplen=78 origlen=78\n\
         eth <MAC_1> -> <MAC_2> type=0x0800\n\
         ipv4 <IP_1> -> <IP_2> proto=17 ttl=64\n\
         udp 40000 -> 53 len=44\n\
         dns query <HOST_1> type=A\n\
         # packet 2 ts=2023-11-14T22:13:21.250000+00:00 caplen=98 origlen=98\n\
         eth <MAC_1> -> <MAC_2> type=0x0800\n\
         ipv4 <IP_1> -> <IP_2> proto=17 ttl=64\n\
         udp 40001 -> 9 len=64\n\
         payload \"GET /x HTTP/1.1 from <IP_1> mail <EMAIL_1>\"\n"
    );
    assert_eq!(
        fs::read_dir(&out).unwrap().count(),
        1,
        "only the derivative"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(src.join("_pii/report.json")).unwrap()).unwrap();
    assert_eq!(report["files_extracted"], 1);
    assert_eq!(report["files_processed"], 0);
    assert_eq!(report["extracted"][0]["output_file"], "cap.pcap.txt");
    assert_eq!(report["extracted"][0]["kind"], "derivative");
    // the page a person reads says the capture was converted (spec 6.6)
    let page = fs::read_to_string(src.join("_pii/report.html")).unwrap();
    assert!(page.contains("<tr><td><code>cap.pcap</code></td><td><code>cap.pcap.txt</code></td>"));
    assert!(page.contains("<tr><td>files_extracted</td><td><code>1</code></td></tr>"));
    let man: serde_json::Value =
        serde_json::from_slice(&fs::read(src.join("_pii/manifest.json")).unwrap()).unwrap();
    assert_eq!(man["files"][0]["status"], "extracted");
    assert_eq!(man["files"][0]["encoding"], "utf-8");
    let v = run(&[
        "verify",
        s(&out),
        "--no-progress",
        "--map",
        s(&src.join("_pii/decode.json")),
    ]);
    assert_eq!(
        v.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&v.stdout)
    );
}

#[test]
fn a_dns_name_with_any_ending_gets_one_token_everywhere() {
    let d = scratch("pcap_dns_known");
    let src = d.join("src");
    // the text file comes first in walk order, before the capture names the host
    write(&src.join("a.log"), b"printer01.acme went offline\n");
    let q = dns_query(&["printer01.acme", "cam-4.lobby.site"]);
    write(
        &src.join("cap.pcap"),
        &pcap(&[udp_frame(A, B, 40000, 53, &q)]),
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let text = fs::read_to_string(out.join("cap.pcap.txt")).unwrap();
    assert!(
        text.contains("dns query <HOST_1> type=A\ndns query <HOST_2> type=A\n"),
        "{text}"
    );
    // the known-value rule carries the capture's name into the earlier text file
    assert_eq!(
        fs::read_to_string(out.join("a.log")).unwrap(),
        "<HOST_1> went offline\n"
    );
}

#[test]
fn hostnames_turned_off_leave_dns_names_as_written() {
    let d = scratch("pcap_fqdn_off");
    let src = d.join("src");
    let q = dns_query(&["printer01.acme"]);
    write(
        &src.join("cap.pcap"),
        &pcap(&[udp_frame(A, B, 40000, 53, &q)]),
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--disable",
        "fqdn",
    ]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let text = fs::read_to_string(out.join("cap.pcap.txt")).unwrap();
    assert!(text.contains("dns query printer01.acme type=A"), "{text}");
}

#[test]
fn a_capture_built_to_expand_is_withheld_at_the_limit() {
    let d = scratch("pcap_limit");
    let src = d.join("src");
    // 64 questions, each a pointer to one long name: a small packet, a lot of text
    let long = format!("{}.{}.example.com", "a".repeat(60), "b".repeat(60));
    let mut m = vec![0, 9, 1, 0, 0, 64, 0, 0, 0, 0, 0, 0];
    m.extend(dns_name(&long));
    m.extend([0, 1, 0, 1]);
    for _ in 1..64 {
        m.extend([0xc0, 12, 0, 1, 0, 1]);
    }
    write(
        &src.join("big.pcap"),
        &pcap(&[udp_frame(A, B, 4000, 53, &m)]),
    );
    write(&src.join("plain.log"), b"seen 10.20.30.40\n");
    let cfg = d.join("c.toml");
    write(&cfg, b"[extract]\nmax_out_bytes = 1\n");
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--config",
        s(&cfg),
    ]);
    assert_eq!(
        r.status.code(),
        Some(12),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(!out.join("big.pcap.txt").exists());
    assert!(out.join("plain.log").exists());
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(src.join("_pii/report.json")).unwrap()).unwrap();
    assert_eq!(report["withheld"][0]["file"], "big.pcap");
    assert_eq!(report["withheld"][0]["reason"], "limit");
    // with the default limit the same capture is written
    let out2 = d.join("out2");
    let r = run(&["strip", s(&src), s(&out2), "--no-progress"]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(out2.join("big.pcap.txt").exists());
}

/// The publish gate checks a derivative with the same DNS-name rule as the scrub
/// pass (spec 7.3, 9.3): a capture staged unscrubbed, whose only identifying text is
/// a DNS name with an ending not on the built-in list, must not be published.
#[cfg(feature = "test-faults")]
#[test]
fn the_publish_gate_catches_an_unscrubbed_dns_name() {
    let d = scratch("pcap_gate_dns");
    let src = d.join("src");
    let q = dns_query(&["vault9.zzinternal"]);
    write(
        &src.join("n_plain.pcap"),
        &pcap(&[udp_frame(A, B, 40000, 53, &q)]),
    );
    // the frame's MACs and addresses are allowed, so the name is all the gate can find
    let cfg = d.join("c.toml");
    write(
        &cfg,
        b"allowlist = [\"02:00:00:00:00:a1\", \"02:00:00:00:00:b2\", \"10.20.30.40\", \"10.20.30.41\"]\n",
    );
    let strip = |out: &Path, fault: bool| {
        let mut c = Command::new(bin());
        c.args([
            "strip",
            s(&src),
            s(out),
            "--no-progress",
            "--config",
            s(&cfg),
        ]);
        if fault {
            c.env("PIISCRUB_TEST_FAULT", "raw-stage:n_plain.pcap");
        } else {
            c.env_remove("PIISCRUB_TEST_FAULT");
        }
        c.output().unwrap()
    };
    // without the fault the name is the only replacement and the run is clean
    let clean = d.join("clean");
    let r = strip(&clean, false);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(json(&r)["replacements"], 1);
    let text = fs::read_to_string(clean.join("n_plain.pcap.txt")).unwrap();
    assert!(text.contains("dns query <HOST_1> type=A"), "{text}");

    let out = d.join("out");
    let r = strip(&out, true);
    assert_eq!(
        r.status.code(),
        Some(10),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(!out.join("n_plain.pcap.txt").exists());
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(src.join("_pii/report.json")).unwrap()).unwrap();
    assert_eq!(report["verify"], "FAIL");
    assert_eq!(report["withheld"][0]["reason"], "verify-failed", "{report}");
    for e in walk(&out) {
        let body = fs::read(&e).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&body).contains("zzinternal"),
            "{}",
            e.display()
        );
    }
}

/// After an error that stops the run, a staged derivative is published only if it
/// passes the same capture-aware check (spec 13, 7.3).
#[cfg(all(feature = "test-faults", unix))]
#[test]
fn a_run_stopped_by_an_error_publishes_no_unscrubbed_dns_name() {
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("pcap_gate_dns_error");
    let src = d.join("src");
    let q = dns_query(&["vault9.zzinternal"]);
    write(
        &src.join("n_plain.pcap"),
        &pcap(&[udp_frame(A, B, 40000, 53, &q)]),
    );
    // read after the capture is staged, and unreadable: the run stops with exit 1
    let bad = src.join("z.log");
    write(&bad, b"host 10.1.2.3\n");
    fs::set_permissions(&bad, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&bad).is_ok() {
        // running with privileges that ignore file modes; nothing to test here
        return;
    }
    let cfg = d.join("c.toml");
    write(
        &cfg,
        b"allowlist = [\"02:00:00:00:00:a1\", \"02:00:00:00:00:b2\", \"10.20.30.40\", \"10.20.30.41\"]\n",
    );
    let strip = |out: &Path, fault: bool| {
        let mut c = Command::new(bin());
        c.args([
            "strip",
            s(&src),
            s(out),
            "--no-progress",
            "--config",
            s(&cfg),
        ]);
        if fault {
            c.env("PIISCRUB_TEST_FAULT", "raw-stage:n_plain.pcap");
        } else {
            c.env_remove("PIISCRUB_TEST_FAULT");
        }
        c.output().unwrap()
    };
    // a clean derivative is still published on this path
    let clean = d.join("clean");
    assert_eq!(strip(&clean, false).status.code(), Some(1));
    let text = fs::read_to_string(clean.join("n_plain.pcap.txt")).unwrap();
    assert!(text.contains("dns query <HOST_1> type=A"), "{text}");
    // the unscrubbed one is not
    let out = d.join("out");
    assert_eq!(strip(&out, true).status.code(), Some(1));
    assert!(!out.join("n_plain.pcap.txt").exists());
    for e in walk(&out) {
        let body = fs::read(&e).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&body).contains("zzinternal"),
            "{}",
            e.display()
        );
    }
    fs::set_permissions(&bad, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Every file under `dir`, recursively.
#[cfg(feature = "test-faults")]
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Ruling R32, refined by R32b: an object, an array or a pipe after a login or
/// credential key in a capture's text is not a value, but a value after one opener is
/// (the `7` of `"token": [7]`). The derivative passes its check, scan counts what strip
/// replaces, and nothing with no letter or digit reaches the map.
#[test]
fn braces_brackets_and_pipes_after_a_login_key_in_a_capture_scrub_cleanly() {
    let d = scratch("pcap_r32");
    let src = d.join("src");
    let pay = b"{\"user\": {\"id\": 5}, \"token\": [7]} user=| login={} from 10.20.30.40";
    write(
        &src.join("cap.pcap"),
        &pcap(&[udp_frame(A, B, 40001, 9, pay)]),
    );
    write(&src.join("b.json"), b"{\"user\": {\"id\": 5}}\n");
    let scan = run(&["scan", s(&src), "--no-progress"]);
    assert_eq!(scan.status.code(), Some(0));
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(json(&scan)["would_replace"], json(&r)["replacements"]);
    let text = fs::read_to_string(out.join("cap.pcap.txt")).unwrap();
    let payload = text.lines().last().unwrap();
    assert_eq!(
        payload,
        "payload \"{\"user\": {\"id\": 5}, \"token\": [<SECRET_1>]} user=| login={} from <IP_1>\""
    );
    assert!(out.join("b.json").is_file());
    let map = src.join("_pii/decode.json");
    let j: serde_json::Value = serde_json::from_slice(&fs::read(&map).unwrap()).unwrap();
    for (k, v) in j.as_object().unwrap() {
        let o = v["original"].as_str().unwrap_or("");
        assert!(o.chars().any(|c| c.is_alphanumeric()), "{k}: {o}");
    }
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(
        v.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&v.stdout)
    );
}
