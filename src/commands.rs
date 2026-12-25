//! `verify`, `reverse` and `--selftest` (spec 2.5, 7.4, 10.1).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::encoding::{self, Enc, Kind};
use crate::engine::{Engine, KnownSet, Uses};
use crate::error::{Error, Result};
use crate::fsutil;
use crate::json::{J, Obj};
use crate::pystr::PyStr;
use crate::rewrite::{self, Place};
use crate::run::Outcome;
use crate::setup::{self, Common};
use crate::to_check::ToCheck;
use crate::vault::Vault;
use crate::verify;

pub fn verify(target: &Path, common: &Common, map: Option<&Path>) -> Result<Outcome> {
    let dst =
        fsutil::resolve(target).map_err(|e| Error::io("cannot resolve the target", target, e))?;
    if !dst.is_dir() {
        return Err(Error::Op(format!(
            "target is not an existing folder ({})",
            dst.display()
        )));
    }
    let prep = setup::prepare(common)?;
    let map_path: Option<PathBuf> = match (map, &common.project) {
        (Some(m), _) => Some(m.to_path_buf()),
        (None, Some(p)) => Some(p.join("map.json")).filter(|p| p.is_file()),
        (None, None) => None,
    };
    let mut vault = match &map_path {
        Some(m) => setup::read_map(m, true)?,
        None => Vault::new(),
    };
    let map_warning = setup::map_warning(&vault, false);
    setup::apply_entities(&mut vault, &prep.rows, &prep.classifier);
    let known = if map_path.is_some() || !prep.rows.is_empty() {
        KnownSet::build(&vault, 0..vault.len(), &prep.known_skip())
    } else {
        KnownSet::default()
    };
    let engine = Engine {
        dets: &prep.dets,
        known: vec![&known],
        structured: false,
        dns: None,
    };
    // flat memory however many leaks: a count and the first 50 (spec 7.4, audit 4 B2)
    let mut log = verify::LeakLog::new(None);
    let mut places = ToCheck::new(&vault);
    // members too large to hold in memory go to a private folder that is removed
    // after each archive (spec 9.5)
    let mut spill = crate::archive::check::Spill::fresh(std::env::temp_dir().join(format!(
        ".piiscrub-verify-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    )));
    let arch = (prep.cfg.extract_limits, &mut spill);
    let stray = verify::verify_tree(&engine, &dst, &|_| false, &mut log, arch, &mut places);
    let spill_warning = spill.take_warning();
    spill.clear();
    let stray = stray?;
    let leaks: Vec<J> = log.first.iter().map(verify::Leak::to_json).collect();
    let clean = log.is_empty() && stray.is_empty();
    let mut summary = Obj::new()
        .put("clean", J::Bool(clean))
        .put("leak_count", J::Int(log.count as i64))
        .put(
            "stray_sidecars",
            J::Arr(stray.iter().map(|s| J::Str(s.clone())).collect()),
        )
        .put(
            "known_value_check",
            J::s(if map_path.is_some() { "run" } else { "skipped" }),
        )
        .put("leaks", J::Arr(leaks));
    // verify writes no report, so the places it asks to check stand here (ruling R41 c)
    if places.count > 0 {
        let lines = places.lines().iter().map(|l| J::s(l)).collect();
        summary.push("places_to_check", J::Arr(lines));
    }
    Ok(Outcome {
        summary: summary.build(),
        code: if clean { 0 } else { 10 },
        stderr: map_warning
            .into_iter()
            .chain(spill_warning)
            .map(|w| format!("warning: {w}"))
            .chain(places.notes(
                "listed in the summary (at most 10 a file and 200 lines; after a key word that was itself replaced only with --map or --project)",
            ))
            .collect(),
    })
}

/// Restore every token in a text file from a decode map or vault map (spec 10.1). A
/// folder goes to `revtree::reverse_tree` (feature F9).
pub fn reverse(input: &Path, output: &Path, map: &Path) -> Result<Outcome> {
    let inp = fsutil::resolve(input).map_err(|e| Error::io("cannot resolve", input, e))?;
    let out = fsutil::resolve(output).map_err(|e| Error::io("cannot resolve", output, e))?;
    if !inp.is_file() {
        return Err(Error::Op(format!(
            "input is not a file ({})",
            inp.display()
        )));
    }
    if !map.is_file() {
        return Err(Error::Op(format!("map not found ({})", map.display())));
    }
    let vault = setup::read_map(map, true)?;
    let map_warning = setup::map_warning(&vault, false);
    let table: HashMap<&str, &PyStr> = vault
        .entries
        .iter()
        .map(|e| (e.token.as_ref(), &e.original))
        .collect();
    let data = std::fs::read(&inp).map_err(|e| Error::io("cannot read", &inp, e))?;
    let enc = match encoding::classify(&data) {
        Kind::Text(e) => e,
        _ => {
            return Err(Error::Op(format!(
                "cannot read the input as text ({})",
                inp.display()
            )));
        }
    };
    let mut text = String::new();
    let mut dec = encoding::Decoder::new(enc);
    dec.decode(&data, &mut text)
        .map_err(|_| Error::Op(format!("cannot decode ({})", inp.display())))?;
    let (restored, n) = restore(
        &text,
        &table,
        &inp.file_name().unwrap_or_default().to_string_lossy(),
    );
    let mut bytes = enc.bom().to_vec();
    match enc {
        Enc::Utf8 | Enc::Utf8Sig => bytes.extend(restored.to_escaped_bytes()),
        _ => {
            let s = restored.as_str().ok_or_else(|| {
                Error::Op(format!(
                    "a restored value cannot be written in the file's encoding ({})",
                    inp.display()
                ))
            })?;
            encoding::encode(enc, s, &mut bytes).map_err(|c| {
                Error::Op(format!(
                    "a restored value holds U+{:04X}, which the file's encoding cannot hold ({})",
                    c as u32,
                    inp.display()
                ))
            })?;
        }
    }
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::io("cannot create the output folder", parent, e))?;
    }
    // stopped before the output is written: a stop never leaves a restored file (spec 13)
    crate::interrupt::check()?;
    // the restored file holds real values, so it is private from the start (R27)
    fsutil::write_atomic(&out, &bytes, true).map_err(|e| Error::io("cannot write", &out, e))?;
    let summary = Obj::new()
        .put("restored_tokens", J::Int(n as i64))
        .put("output", J::s(&out.to_string_lossy()))
        .build();
    Ok(Outcome {
        summary,
        code: 0,
        stderr: map_warning
            .map(|w| format!("warning: {w}"))
            .into_iter()
            .collect(),
    })
}

/// Restore every token in pasted text, for the window's Reverse of pasted text (spec
/// 14.1 item 3, D-Q8.4): the same map reading and the same restore as `reverse` of a
/// UTF-8 file, with the result kept in memory and nothing written. The text comes back
/// as the bytes `reverse` would write for that file, read as UTF-8.
pub fn reverse_text(text: &str, map: &Path) -> Result<(String, Outcome)> {
    if !map.is_file() {
        return Err(Error::Op(format!("map not found ({})", map.display())));
    }
    let vault = setup::read_map(map, true)?;
    let map_warning = setup::map_warning(&vault, false);
    let table: HashMap<&str, &PyStr> = vault
        .entries
        .iter()
        .map(|e| (e.token.as_ref(), &e.original))
        .collect();
    let (restored, n) = restore(text, &table, "");
    // a stop (the window's Cancel) shows nothing
    crate::interrupt::check()?;
    let shown = String::from_utf8_lossy(&restored.to_escaped_bytes()).into_owned();
    let summary = Obj::new().put("restored_tokens", J::Int(n as i64)).build();
    let outcome = Outcome {
        summary,
        code: 0,
        stderr: map_warning
            .map(|w| format!("warning: {w}"))
            .into_iter()
            .collect(),
    };
    Ok((shown, outcome))
}

/// Replace each `<...>` that names a token in the map, each original written as the place
/// it stands in asks for (`rewrite`, R36). Time grows with the text, not with the size of
/// the map (I-091), and a token may be of any length.
fn restore(text: &str, table: &HashMap<&str, &PyStr>, name: &str) -> (PyStr, usize) {
    let quotes = table.values().any(|v| rewrite::is_quoted(v));
    let mut out = Vec::with_capacity(text.len());
    let n = rewrite::restore(
        &mut Place::of_file(name, quotes),
        text,
        &|inner| table.get(format!("<{inner}>").as_str()).copied(),
        &mut out,
    );
    (PyStr::from_wtf8(&out), n)
}

/// Tokenise a built-in sample and check the result (spec 2.5).
pub fn selftest() -> std::result::Result<(), String> {
    let sample = "User a@Example.com from 10.0.0.5 hit https://host.corp/x and again 10.0.0.5; mac de:ad:be:ef:00:11 path C:\\Users\\jdoe\\app.log password=s3cr3tvalue";
    let common = Common::default();
    let prep = setup::prepare(&common).map_err(|e| e.to_string())?;
    let mut vault = Vault::new();
    let known = KnownSet::default();
    let engine = Engine {
        dets: &prep.dets,
        known: vec![&known],
        structured: false,
        dns: None,
    };
    let mut uses = Uses::default();
    let (out, _) = engine.whole(Some(&mut vault), sample, false, &[], &mut uses);
    if uses.replacements == 0 {
        return Err("no values were found".into());
    }
    let ips: Vec<&str> = vault
        .entries
        .iter()
        .filter(|e| vault.category(e) == "ipv4")
        .map(|e| e.token.as_ref())
        .collect();
    if ips.len() != 1 {
        return Err(format!("one value got {} tokens", ips.len()));
    }
    let table: HashMap<&str, &PyStr> = vault
        .entries
        .iter()
        .map(|e| (e.token.as_ref(), &e.original))
        .collect();
    if restore(&out, &table, "").0.as_str() != Some(sample) {
        return Err("reverse did not restore the sample".into());
    }
    let mut again = Uses::default();
    let (_, found) = engine.whole(None, &out, false, &[], &mut again);
    if !found.is_empty() {
        return Err("values remain after tokenising".into());
    }
    Ok(())
}
