//! The operator's entity table (spec 5.5): CSV with `id,type,pretty_name,identifiers,notes`.

use std::collections::HashMap;
use std::path::Path;

use crate::error::{Error, Result};
use crate::text;

#[derive(Clone, Debug)]
pub struct EntityRow {
    pub id: String,
    pub typ: String,
    pub pretty: String,
    pub identifiers: Vec<String>,
    pub notes: String,
}

/// Read the table. Rows with an empty id or no identifiers are skipped; an identifier
/// listed under two entities is an error naming both (I-057).
pub fn load(path: &Path) -> Result<Vec<EntityRow>> {
    let bad = |m: String| Error::Op(format!("{}: {m}", path.display()));
    let raw = std::fs::read(path).map_err(|e| bad(format!("cannot read the entity table: {e}")))?;
    let body = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    let text =
        std::str::from_utf8(body).map_err(|_| bad("the entity table is not UTF-8 text".into()))?;
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| bad(format!("cannot read the entity table header: {e}")))?
        .iter()
        .map(|h| h.trim().to_string())
        .collect();
    let col = |name: &str| headers.iter().position(|h| h == name);
    let (Some(ci), Some(cident)) = (col("id"), col("identifiers")) else {
        return Err(bad(
            "the entity table needs the columns id and identifiers".into()
        ));
    };
    let (ct, cp, cn) = (col("type"), col("pretty_name"), col("notes"));
    let mut rows = Vec::new();
    let mut owner: HashMap<String, String> = HashMap::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|e| bad(format!("cannot read the entity table: {e}")))?;
        let get = |c: Option<usize>| c.and_then(|i| rec.get(i)).unwrap_or("").trim().to_string();
        let id = get(Some(ci));
        if id.is_empty() {
            continue;
        }
        let mut idents: Vec<String> = Vec::new();
        for s in get(Some(cident))
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !idents
                .iter()
                .any(|x| text::casefold(x) == text::casefold(s))
            {
                idents.push(s.to_string());
            }
        }
        if idents.is_empty() {
            continue;
        }
        for ident in &idents {
            let key = text::casefold(ident).into_owned();
            if let Some(first) = owner.get(&key)
                && first != &id
            {
                return Err(bad(format!(
                    "an identifier is listed under two entities, rows {first} and {id}; give it to one of them"
                )));
            }
            owner.insert(key, id.clone());
        }
        let typ = match get(ct) {
            t if t.is_empty() => "device".to_string(),
            t => t,
        };
        rows.push(EntityRow {
            id,
            typ,
            pretty: get(cp),
            identifiers: idents,
            notes: get(cn),
        });
    }
    Ok(rows)
}
