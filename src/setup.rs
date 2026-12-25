//! Everything checked before a run reads any input (spec 2.6 step 1): settings,
//! custom rules, the entity table, and the detector set built from them.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::config::{self, Config, RuleKind};
use crate::detect::{self, CustomRegex, DetInfo, Detectors, IdentClassifier, Literal};
use crate::entities::{self, EntityRow};
use crate::error::{Error, Result};
use crate::text;
use crate::vault::Vault;

/// Options shared by scan, strip and verify.
#[derive(Clone, Debug, Default)]
pub struct Common {
    pub config: Option<PathBuf>,
    pub profile: Option<String>,
    pub project: Option<PathBuf>,
    pub entities: Option<PathBuf>,
    pub layer: config::Layer,
    pub no_progress: bool,
}

pub struct Prepared {
    pub cfg: Config,
    pub rows: Vec<EntityRow>,
    pub dets: Detectors,
    pub classifier: IdentClassifier,
}

impl Prepared {
    /// Which map entries are never known values (spec 4.3): allowlisted ones, and
    /// well-known addresses unless the entry belongs to an entity, since entity
    /// identifiers override the exemption. Strip and verify share this one rule.
    pub fn known_skip(&self) -> impl Fn(&str, &str, bool) -> bool + '_ {
        let allow: HashSet<String> = self
            .cfg
            .allowlist
            .iter()
            .map(|a| text::casefold(a).into_owned())
            .collect();
        move |cat: &str, orig: &str, entity: bool| {
            allow.contains(text::casefold(orig).as_ref())
                || (!entity && self.cfg.keep_wellknown && crate::canon::is_wellknown(cat, orig))
        }
    }
}

/// Settings, entity table and detectors, in that order; any failure is an error
/// before anything is created.
pub fn prepare(c: &Common) -> Result<Prepared> {
    let vault_cfg = c.project.as_ref().map(|p| p.join("piiscrub.toml"));
    let cfg = config::resolve(
        config::Cli {
            profile: c.profile.as_deref(),
            config: c.config.as_deref(),
            layer: c.layer.clone(),
        },
        vault_cfg.as_deref(),
    )?;
    let ent_path: Option<PathBuf> = match (&c.entities, &c.project) {
        (Some(e), _) => {
            if !e.is_file() {
                return Err(Error::Op(format!(
                    "entity table not found ({})",
                    e.display()
                )));
            }
            Some(e.clone())
        }
        (None, Some(p)) => Some(p.join("entities.csv")).filter(|p| p.is_file()),
        (None, None) => None,
    };
    let rows = match &ent_path {
        Some(p) => entities::load(p)?,
        None => Vec::new(),
    };
    let classifier = IdentClassifier::new(&cfg.extra_tlds);
    let dets = build_detectors(&cfg, &rows, &classifier)?;
    Ok(Prepared {
        cfg,
        rows,
        dets,
        classifier,
    })
}

fn build_detectors(
    cfg: &Config,
    rows: &[EntityRow],
    classifier: &IdentClassifier,
) -> Result<Detectors> {
    let mut infos: Vec<DetInfo> = Vec::new();
    let mut customs = Vec::new();
    let mut literals = Vec::new();
    for (k, rule) in cfg.custom.iter().enumerate() {
        infos.push(DetInfo {
            category: rule.name.clone(),
            prefix: detect::prefix_from_name(&rule.name),
            priority: 100,
            fold: false,
            entity: None,
            builtin: false,
        });
        let det = (infos.len() - 1) as u16;
        match rule.kind {
            RuleKind::Literal => literals.push(Literal {
                text: rule.value.clone(),
                det,
                bounded: false,
            }),
            RuleKind::Regex => {
                let pat = rule.compiled.as_deref().unwrap_or(&rule.value);
                // the compiler's message quotes the pattern: a fixed sentence only (2.4)
                let re = Regex::new(pat).map_err(|_| {
                    Error::Op(format!(
                        "custom rule {} ('{}') is not a regular expression this build can compile",
                        k + 1,
                        rule.name
                    ))
                })?;
                let pii = re.capture_names().position(|n| n == Some("pii"));
                customs.push(CustomRegex {
                    re,
                    pii,
                    det,
                    max_len: detect::max_match_bytes(pat),
                    spans_lines: detect::can_match_newline(pat),
                });
            }
        }
    }
    let words: Vec<&String> = cfg.denylist.iter().filter(|w| !w.is_empty()).collect();
    if !words.is_empty() {
        infos.push(DetInfo {
            category: "denylist".into(),
            prefix: "DENY".into(),
            priority: 110,
            fold: true,
            entity: None,
            builtin: false,
        });
        let det = (infos.len() - 1) as u16;
        for w in words {
            literals.push(Literal {
                text: w.clone(),
                det,
                bounded: false,
            });
        }
    }
    for row in rows {
        for ident in &row.identifiers {
            let (cat, prefix) = classifier.classify(ident);
            let det = match infos.iter().position(|i| {
                i.entity.as_deref() == Some(&row.id) && i.category == cat && i.prefix == prefix
            }) {
                Some(d) => d as u16,
                None => {
                    infos.push(DetInfo {
                        category: cat.into(),
                        prefix: prefix.into(),
                        priority: 120,
                        fold: true,
                        entity: Some(row.id.clone()),
                        builtin: false,
                    });
                    (infos.len() - 1) as u16
                }
            };
            literals.push(Literal {
                text: ident.clone(),
                det,
                bounded: true,
            });
        }
    }
    let opts = detect::Options {
        enabled: cfg.enabled.iter().cloned().collect(),
        keep_wellknown: cfg.keep_wellknown,
        keep_syslog_pairs: cfg.keep_syslog_pairs,
        extra_tlds: cfg.extra_tlds.clone(),
        allowlist: cfg
            .allowlist
            .iter()
            .map(|a| text::casefold(a).into_owned())
            .collect::<HashSet<_>>(),
    };
    Ok(Detectors::new(&opts, infos, customs, literals))
}

/// Register the entity table in the map and link its identifiers (spec 5.5).
pub fn apply_entities(vault: &mut Vault, rows: &[EntityRow], classifier: &IdentClassifier) {
    for r in rows {
        vault.register_entity(&r.id, &r.typ, &r.pretty, &r.notes);
    }
    for r in rows {
        for ident in &r.identifiers {
            let (cat, prefix) = classifier.classify(ident);
            vault.link_identifier(ident, cat, prefix, &r.id);
        }
    }
}

/// The warning for a map that held entries whose key is not a token (left out when it
/// was read, see `Vault::ignored`). It gives only the count: such a key may be any text.
pub fn map_warning(vault: &Vault, saved: bool) -> Option<String> {
    (vault.ignored > 0).then(|| {
        let n = vault.ignored;
        let what = if n == 1 {
            "1 entry or key_index line whose key is not a token".to_string()
        } else {
            format!("{n} entries or key_index lines whose key is not a token")
        };
        if saved {
            format!("the map is damaged: {what} ignored, and left out of the map this run saves")
        } else {
            format!("the map is damaged: {what} ignored")
        }
    })
}

/// Read a map file: a vault `map.json`, or with `allow_decode` a `decode.json`.
pub fn read_map(path: &Path, allow_decode: bool) -> Result<Vault> {
    let data = std::fs::read(path)
        .map_err(|e| Error::Op(format!("cannot read the map: {e} ({})", path.display())))?;
    Vault::load(&data, allow_decode)
        .map_err(|e| Error::Op(format!("cannot load the map: {e} ({})", path.display())))
}
