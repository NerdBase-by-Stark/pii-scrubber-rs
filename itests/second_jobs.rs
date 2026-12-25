//! The LLM pass (spec 11) with `--jobs` (feature F12): with a stand-in model in place of
//! the HTTP client, what the model is asked, in order, and everything the run leaves
//! equal one worker's. `f12.llm.flagged_values_same` checks the same with the real
//! client, which needs a loopback port. From audit C9-1.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use piiscrub_rs::config::Layer;
use piiscrub_rs::run::{self, RunArgs};
use piiscrub_rs::second_pass::{Model, SecondPass};
use piiscrub_rs::setup::Common;

type Log = Rc<RefCell<Vec<String>>>;

struct Stub {
    words: Vec<String>,
    log: Log,
}

impl Model for Stub {
    fn ask(&mut self, piece: &str) -> Result<String, String> {
        self.log.borrow_mut().push(piece.to_string());
        let found: Vec<&str> = self
            .words
            .iter()
            .map(String::as_str)
            .filter(|w| piece.contains(w))
            .collect();
        Ok(if found.is_empty() {
            "NONE".into()
        } else {
            found.join("\n")
        })
    }
}

fn gather(root: &Path, dir: &Path, into: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd {
        let p = e.unwrap().path();
        if p.is_dir() {
            gather(root, &p, into);
        } else {
            let rel = p.strip_prefix(root).unwrap().to_str().unwrap().to_string();
            // reports and the manifest hold the time of the run
            if rel.contains("report") || rel.contains("manifest") || rel.contains("/runs/") {
                continue;
            }
            into.insert(rel, fs::read(&p).unwrap());
        }
    }
}

#[test]
fn the_llm_pass_asks_and_leaves_the_same_with_any_number_of_workers() {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("second_jobs");
    let _ = fs::remove_dir_all(&d);
    let src = d.join("src");
    let words: Vec<String> = (0..40).map(|k| format!("ProjWord{k:02}zed")).collect();
    for i in 0..240usize {
        let mut t = String::new();
        for l in 0..(1 + i % 9) {
            let w = &words[(i * 7 + l * 3) % words.len()];
            t.push_str(&format!(
                "rec-{i}-{l} about {w} from 10.20.{}.{} mail u{}.x@example.org seen acct{}q\n",
                i % 200,
                l + 1,
                (i + l) % 30,
                (i * 3 + l) % 25
            ));
        }
        if i > 230 {
            for who in 0..25 {
                t.push_str(&format!("open /home/acct{who}q/x\n"));
            }
        }
        let p = src.join(format!("d{}/f{i:04}.log", i % 5));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, t).unwrap();
    }
    let cfg = d.join("llm.toml");
    fs::write(&cfg, "[llm]\nmax_chars = 400\n").unwrap();
    let left = |jobs: usize| {
        for n in ["out", "vault", "zone"] {
            let _ = fs::remove_dir_all(d.join(n));
        }
        let log: Log = Rc::default();
        let make = |_: &piiscrub_rs::config::Config| {
            Ok(SecondPass::new(
                Box::new(Stub {
                    words: words.clone(),
                    log: log.clone(),
                }),
                400,
                false,
            ))
        };
        let a = RunArgs {
            source: src.clone(),
            target: Some(d.join("out")),
            common: Common {
                config: Some(cfg.clone()),
                project: Some(d.join("vault")),
                no_progress: true,
                layer: Layer::default(),
                ..Common::default()
            },
            pii_dir: Some(d.join("zone")),
            emit_entities: false,
            jobs,
        };
        let r = run::run_with(&a, Some(&make)).unwrap();
        let mut files = BTreeMap::new();
        for n in ["out", "vault", "zone"] {
            gather(&d, &d.join(n), &mut files);
        }
        let asked = log.borrow().clone();
        (r.code, r.stderr, asked, files)
    };
    let one = left(1);
    assert_eq!(one.0, 0, "{:?}", one.1);
    assert!(one.2.len() > 50, "too few requests: {}", one.2.len());
    let map = String::from_utf8_lossy(&one.3["vault/map.json"]).into_owned();
    assert!(map.contains("LLM_"), "no value came from the model");
    let text = String::from_utf8_lossy(&one.3["out/d0/f0000.log"]).into_owned();
    assert!(
        !text.contains("ProjWord") && !text.contains("acct"),
        "{text}"
    );
    for jobs in [2, 3, 4, 8, 4, 2] {
        let many = left(jobs);
        assert_eq!(many.0, one.0, "{jobs}: exit code");
        assert_eq!(many.1, one.1, "{jobs}: stderr");
        assert!(many.2 == one.2, "{jobs}: the requests differ");
        assert_eq!(
            many.3.keys().collect::<Vec<_>>(),
            one.3.keys().collect::<Vec<_>>(),
            "{jobs}: files"
        );
        for (k, v) in &one.3 {
            assert!(many.3[k] == *v, "{jobs}: {k} differs");
        }
    }
}
