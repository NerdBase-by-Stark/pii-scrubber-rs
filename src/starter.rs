//! `--emit-entities` (spec 5.5, I-062, chunk C2): a starter entity table for the
//! operator to fill in. It holds real values, so it is written private into the
//! sensitive zone, never into the target.

use std::path::Path;

use crate::error::{Error, Result};
use crate::fsutil;
use crate::pystr::PyStr;
use crate::vault::Vault;

pub const FILE: &str = "entities_starter.csv";

const CATEGORIES: &[&str] = &["ipv4", "ipv6", "mac", "email", "fqdn", "host"];
const HEADER: &str = "id,type,pretty_name,identifiers,notes\r\n";
const EXAMPLE: &str = "# fill 'id' (e.g. core-switch-alpha) + group identifiers,device,Core Switch Alpha,10.0.0.5;SRV-AB12,example row\r\n";

fn csv_field(out: &mut Vec<u8>, f: &[u8]) {
    if f.iter().any(|b| matches!(b, b',' | b'"' | b'\r' | b'\n')) {
        out.push(b'"');
        for &b in f {
            if b == b'"' {
                out.push(b'"');
            }
            out.push(b);
        }
        out.push(b'"');
    } else {
        out.extend_from_slice(f);
    }
}

/// The values of the listed categories that belong to no entity (an entry that is an
/// entity identifier, or is superseded by one, belongs to it), once each, sorted.
pub fn rows(vault: &Vault) -> Vec<PyStr> {
    let mut vals: Vec<PyStr> = vault
        .entries
        .iter()
        .enumerate()
        .filter(|(i, e)| {
            CATEGORIES.contains(&vault.category(e))
                && e.entity.is_none()
                && vault.entries[vault.current(*i as u32) as usize]
                    .entity
                    .is_none()
        })
        .map(|(_, e)| e.original.clone())
        .collect();
    vals.sort_by_cached_key(|v| v.code_points().collect::<Vec<u32>>());
    vals.dedup();
    vals
}

/// Write the table at `path` (0600). Returns the number of value rows.
pub fn write(vault: &Vault, path: &Path) -> Result<usize> {
    let vals = rows(vault);
    let mut out = Vec::with_capacity(HEADER.len() + EXAMPLE.len() + vals.len() * 24);
    out.extend_from_slice(HEADER.as_bytes());
    out.extend_from_slice(EXAMPLE.as_bytes());
    for v in &vals {
        out.extend_from_slice(b",device,,");
        csv_field(&mut out, &v.to_escaped_bytes());
        out.extend_from_slice(b",\r\n");
    }
    fsutil::write_atomic(path, &out, true).map_err(|e| Error::io("cannot write", path, e))?;
    Ok(vals.len())
}
