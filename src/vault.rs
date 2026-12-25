//! The identity map (spec 6.1 to 6.4): every token with its original value, in the
//! byte layout of the Python edition, loaded straight into typed structures.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io::{self, Write};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::canon;
use crate::engine;
use crate::hashindex::{self, HashIndex};
use crate::json::{self, J, Obj};
use crate::pystr::PyStr;
use crate::text;

pub const SCHEMA: &str = "piiscrub-vault/1";

pub type Eid = u32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
    Original,
    Category,
    Count,
    Files,
    Entity,
    SupersededBy,
    Supersedes,
    Extra(u16),
}

pub struct Entry {
    pub token: Box<str>,
    pub original: PyStr,
    pub cat: u16,
    pub count: i64,
    pub files: Vec<u32>,
    pub entity: Option<Box<str>>,
    pub superseded_by: Option<Box<str>>,
    pub supersedes: Option<Vec<Box<str>>>,
    extra: Vec<(PyStr, J)>,
    /// Key order as read, when it differs from the order the Python edition writes.
    layout: Option<Box<[Field]>>,
}

impl Entry {
    fn fields(&self) -> Vec<Field> {
        if let Some(l) = &self.layout {
            return l.to_vec();
        }
        let mut f = vec![
            Field::Original,
            Field::Category,
            Field::Count,
            Field::Files,
            Field::Entity,
        ];
        if self.superseded_by.is_some() {
            f.push(Field::SupersededBy);
        }
        if self.supersedes.is_some() {
            f.push(Field::Supersedes);
        }
        f
    }
}

#[derive(Default)]
pub struct Vault {
    pub entries: Vec<Entry>,
    /// Token text to entry, through the token stored in the entry.
    by_token: HashIndex,
    keys: Vec<(Box<[u8]>, Eid)>,
    /// `key_index` key to its position in `keys`.
    key_lookup: HashIndex,
    cats: Vec<Box<str>>,
    cat_lookup: HashMap<Box<str>, u16>,
    files: Vec<PyStr>,
    file_lookup: HashMap<PyStr, u32>,
    counters: Vec<(String, i64)>,
    counter_lookup: HashMap<String, usize>,
    entities: Vec<(String, J)>,
    entity_lookup: HashMap<String, usize>,
    entity_counters: Vec<(String, i64)>,
    nets: Vec<(String, String)>,
    net_lookup: HashMap<String, usize>,
    extra: Vec<(PyStr, J)>,
    canon_index: HashMap<u64, Eid>,
    /// Entries whose key is not a token, and `key_index` lines that name such a key,
    /// left out when the map was read (never used, and not written back).
    pub ignored: usize,
}

fn canon_hash(cat: &str, canonical: &str) -> u64 {
    let mut h = DefaultHasher::new();
    cat.hash(&mut h);
    canonical.hash(&mut h);
    h.finish()
}

fn plain_key(cat: &str, key: &str) -> Vec<u8> {
    format!("C\u{0}{cat}\u{0}{key}").into_bytes()
}

fn entity_key(eid: &str, prefix: &str, key: &str) -> Vec<u8> {
    format!("E\u{0}{eid}\u{0}{prefix}\u{0}{key}").into_bytes()
}

/// The label prefix of an entity type (spec 5.5).
pub fn entity_prefix(typ: &str) -> String {
    match typ.to_lowercase().as_str() {
        "device" => "DEV".into(),
        "person" => "USR".into(),
        "site" => "SITE".into(),
        "service" => "SVC".into(),
        _ => {
            let p: String = typ
                .to_uppercase()
                .chars()
                .filter(|c| c.is_ascii_uppercase())
                .take(4)
                .collect();
            if p.is_empty() { "ENT".into() } else { p }
        }
    }
}

impl Vault {
    pub fn new() -> Self {
        Vault::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn category(&self, e: &Entry) -> &str {
        &self.cats[e.cat as usize]
    }

    fn cat_id(&mut self, cat: &str) -> u16 {
        if let Some(&i) = self.cat_lookup.get(cat) {
            return i;
        }
        self.cats.push(cat.into());
        let i = (self.cats.len() - 1) as u16;
        self.cat_lookup.insert(cat.into(), i);
        i
    }

    pub fn file_id(&mut self, f: &PyStr) -> u32 {
        if let Some(&i) = self.file_lookup.get(f) {
            return i;
        }
        self.files.push(f.clone());
        let i = (self.files.len() - 1) as u32;
        self.file_lookup.insert(f.clone(), i);
        i
    }

    pub fn token_id(&self, token: &str) -> Option<Eid> {
        self.by_token
            .candidates(hashindex::hash(token.as_bytes()))
            .find(|&e| &*self.entries[e as usize].token == token)
    }

    fn key_id(&self, key: &[u8]) -> Option<Eid> {
        self.key_lookup
            .candidates(hashindex::hash(key))
            .map(|i| &self.keys[i as usize])
            .find(|(k, _)| &**k == key)
            .map(|(_, e)| *e)
    }

    /// Follow `superseded_by` to the token in use now (bounded, loop-safe).
    pub fn current(&self, mut eid: Eid) -> Eid {
        for _ in 0..32 {
            match self.entries[eid as usize]
                .superseded_by
                .as_deref()
                .and_then(|t| self.token_id(t))
            {
                Some(next) if next != eid => eid = next,
                _ => break,
            }
        }
        eid
    }

    fn add_key(&mut self, key: Vec<u8>, eid: Eid) {
        self.key_lookup
            .insert(hashindex::hash(&key), self.keys.len() as u32);
        self.keys.push((key.into(), eid));
    }

    fn index_canonical(&mut self, eid: Eid) {
        let e = &self.entries[eid as usize];
        let cat = &self.cats[e.cat as usize];
        if let Some(orig) = e.original.as_str()
            && let Some(c) = canon::canonical(cat, orig)
        {
            self.canon_index.entry(canon_hash(cat, &c)).or_insert(eid);
        }
    }

    fn counter_next(&mut self, name: &str) -> i64 {
        match self.counter_lookup.get(name) {
            Some(&i) => {
                self.counters[i].1 += 1;
                self.counters[i].1
            }
            None => {
                self.counters.push((name.to_string(), 1));
                self.counter_lookup
                    .insert(name.to_string(), self.counters.len() - 1);
                1
            }
        }
    }

    fn mint(
        &mut self,
        counter: &str,
        original: &str,
        cat: &str,
        entity: Option<&str>,
        key: Vec<u8>,
    ) -> Eid {
        let token = loop {
            let n = self.counter_next(counter);
            let t = format!("<{counter}_{n}>");
            if self.token_id(&t).is_none() {
                break t;
            }
        };
        let cat = self.cat_id(cat);
        self.entries.push(Entry {
            token: token.clone().into(),
            original: PyStr::new(original),
            cat,
            count: 0,
            files: Vec::new(),
            entity: entity.map(Into::into),
            superseded_by: None,
            supersedes: None,
            extra: Vec::new(),
            layout: None,
        });
        let eid = (self.entries.len() - 1) as Eid;
        self.by_token.insert(hashindex::hash(token.as_bytes()), eid);
        self.add_key(key, eid);
        self.index_canonical(eid);
        eid
    }

    /// Find the plain token of a value without minting (rules 1 to 3 of spec 5.4).
    /// Rule 3 adds the canonical key, pointing at the entry it found.
    pub fn find_plain(&mut self, cat: &str, value: &str, fold: bool) -> Option<Eid> {
        let (e, add) = self.lookup_plain(cat, value, fold)?;
        if let Some(key) = add {
            self.add_key(key, e);
        }
        Some(e)
    }

    /// Rules 1 to 3 of spec 5.4 without changing the map: the entry, and for rule 3 the
    /// canonical key a value met in text adds.
    fn lookup_plain(&self, cat: &str, value: &str, fold: bool) -> Option<(Eid, Option<Vec<u8>>)> {
        let py_key = if fold {
            text::casefold(value).into_owned()
        } else {
            value.to_string()
        };
        if let Some(e) = self.key_id(&plain_key(cat, &py_key)) {
            return Some((e, None));
        }
        let c = canon::canonical(cat, value)?.into_owned();
        // An older vault can hold several spellings of a login as entries of their own. A
        // new spelling takes the first one's token (R33), as the known-value rule does,
        // and not that of the entry that happens to be written in lower case.
        if cat == "login"
            && let Some(e) = self.first_equivalent(cat, &c)
        {
            let key = plain_key(cat, &c);
            let add = self.key_id(&key).is_none().then_some(key);
            return Some((e, add));
        }
        if c != py_key
            && let Some(e) = self.key_id(&plain_key(cat, &c))
        {
            return Some((e, None));
        }
        self.first_equivalent(cat, &c)
            .map(|e| (e, Some(plain_key(cat, &c))))
    }

    /// The first entry of category `cat`, in map order, whose value has the canonical
    /// form `c`.
    fn first_equivalent(&self, cat: &str, c: &str) -> Option<Eid> {
        let &e = self.canon_index.get(&canon_hash(cat, c))?;
        let entry = &self.entries[e as usize];
        let same = self.cats[entry.cat as usize].as_ref() == cat
            && entry
                .original
                .as_str()
                .and_then(|o| canon::canonical(cat, o))
                .as_deref()
                == Some(c);
        same.then_some(e)
    }

    /// The token for a plain value, minted under its canonical key when new.
    pub fn resolve_plain(&mut self, cat: &str, prefix: &str, value: &str, fold: bool) -> Eid {
        if let Some(e) = self.find_plain(cat, value, fold) {
            return self.current(e);
        }
        let key = match canon::canonical(cat, value) {
            Some(c) => c.into_owned(),
            None if fold => text::casefold(value).into_owned(),
            None => value.to_string(),
        };
        self.mint(prefix, value, cat, None, plain_key(cat, &key))
    }

    fn entity_label(&self, eid: &str) -> Option<String> {
        let &i = self.entity_lookup.get(eid)?;
        self.entities[i]
            .1
            .get("label")
            .and_then(J::as_str)
            .map(str::to_string)
    }

    /// The entity-scoped token for a value of entity `eid` (key case-folded).
    pub fn resolve_entity(&mut self, eid: &str, prefix: &str, cat: &str, value: &str) -> Eid {
        let folded = text::casefold(value);
        let key = entity_key(eid, prefix, &folded);
        if let Some(e) = self.key_id(&key) {
            return self.current(e);
        }
        // the Python edition classes a compressed IPv6 identifier as a host name: a vault
        // it wrote keeps that token (spec 5.5, R7)
        if prefix == "IPV6"
            && let Some(e) = self.key_id(&entity_key(eid, "HOST", &folded))
        {
            return self.current(e);
        }
        let label = self
            .entity_label(eid)
            .unwrap_or_else(|| "ENT0000".to_string());
        self.mint(&format!("{label}.{prefix}"), value, cat, Some(eid), key)
    }

    pub fn has_entities(&self) -> bool {
        !self.entities.is_empty()
    }

    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    /// Give an entity its stable label in file order (spec 5.5).
    pub fn register_entity(&mut self, id: &str, typ: &str, pretty: &str, notes: &str) {
        if let Some(&i) = self.entity_lookup.get(id) {
            let ent = &mut self.entities[i].1;
            for (k, v) in [("pretty", pretty), ("notes", notes)] {
                let empty = ent.get(k).and_then(J::as_str).is_none_or(str::is_empty);
                if !v.is_empty() && empty {
                    ent.set(k, J::s(v));
                }
            }
            return;
        }
        let prefix = entity_prefix(typ);
        let n = match self.entity_counters.iter_mut().find(|(k, _)| *k == prefix) {
            Some(slot) => {
                slot.1 += 1;
                slot.1
            }
            None => {
                self.entity_counters.push((prefix.clone(), 1));
                1
            }
        };
        let rec = Obj::new()
            .put("label", J::s(&format!("{prefix}{n:04}")))
            .put("type", J::s(typ))
            .put("pretty", J::s(pretty))
            .put("notes", J::s(notes))
            .build();
        self.entities.push((id.to_string(), rec));
        self.entity_lookup
            .insert(id.to_string(), self.entities.len() - 1);
    }

    /// Reserve the entity token of an identifier and mark an older plain token of the
    /// same value superseded by it; both keep reversing (spec 5.5).
    pub fn link_identifier(&mut self, ident: &str, cat: &str, prefix: &str, eid: &str) {
        let ent = self.resolve_entity(eid, prefix, cat, ident);
        let fold = !matches!(cat, "ipv4" | "uuid" | "url");
        let plain = [ident.to_string(), text::casefold(ident).into_owned()]
            .iter()
            .find_map(|k| self.key_id(&plain_key(cat, k)))
            // a lookup only: registering an entity adds no plain key, as in the Python
            // edition, so both editions write the same map (spec 6.1, audit 4 B3)
            .or_else(|| self.lookup_plain(cat, ident, fold).map(|(e, _)| e));
        if let Some(p) = plain
            && p != ent
            && self.entries[p as usize].entity.is_none()
        {
            let ent_tok = self.entries[ent as usize].token.clone();
            let p_tok = self.entries[p as usize].token.clone();
            let pe = &mut self.entries[p as usize];
            pe.superseded_by = Some(ent_tok);
            if let Some(l) = &mut pe.layout
                && !l.contains(&Field::SupersededBy)
            {
                let mut v = l.to_vec();
                v.push(Field::SupersededBy);
                *l = v.into();
            }
            let ee = &mut self.entries[ent as usize];
            let sup = ee.supersedes.get_or_insert_with(Vec::new);
            if !sup.contains(&p_tok) {
                sup.push(p_tok);
            }
            if let Some(l) = &mut ee.layout
                && !l.contains(&Field::Supersedes)
            {
                let mut v = l.to_vec();
                v.push(Field::Supersedes);
                *l = v.into();
            }
        }
    }

    /// The structured style's net label, minted in first-seen order (spec 5.8).
    pub fn net_label(&mut self, key: &str) -> String {
        if let Some(&i) = self.net_lookup.get(key) {
            return self.nets[i].1.clone();
        }
        let label = format!("NET{}", self.nets.len() + 1);
        self.nets.push((key.to_string(), label.clone()));
        self.net_lookup.insert(key.to_string(), self.nets.len() - 1);
        label
    }

    /// Record `n` occurrences of entry `eid` in source file `file` (end of run).
    pub fn add_use(&mut self, eid: Eid, file: u32, n: i64) {
        let e = &mut self.entries[eid as usize];
        e.count += n;
        if !e.files.contains(&file) {
            e.files.push(file);
        }
    }

    // ------------------------------------------------------------ writing

    /// One entry, written straight to `w` in the Python layout at nesting `level`.
    fn write_entry<W: Write + ?Sized>(&self, w: &mut W, e: &Entry, level: usize) -> io::Result<()> {
        let pad = |w: &mut W, n: usize| -> io::Result<()> {
            for _ in 0..n {
                w.write_all(b"  ")?;
            }
            Ok(())
        };
        let strings = |w: &mut W, items: &mut dyn Iterator<Item = &PyStr>| -> io::Result<()> {
            let mut first = true;
            for s in items {
                w.write_all(if first { b"[\n" } else { b",\n" })?;
                first = false;
                pad(w, level + 2)?;
                json::write_string(w, s, false)?;
            }
            if first {
                w.write_all(b"[]")
            } else {
                w.write_all(b"\n")?;
                pad(w, level + 1)?;
                w.write_all(b"]")
            }
        };
        w.write_all(b"{\n")?;
        for (k, f) in e.fields().into_iter().enumerate() {
            if k > 0 {
                w.write_all(b",\n")?;
            }
            pad(w, level + 1)?;
            let key = |w: &mut W, name: &str| -> io::Result<()> { write!(w, "\"{name}\": ") };
            match f {
                Field::Original => {
                    key(w, "original")?;
                    json::write_string(w, &e.original, false)?;
                }
                Field::Category => {
                    key(w, "category")?;
                    json::write_string(w, &PyStr::new(&self.cats[e.cat as usize]), false)?;
                }
                Field::Count => {
                    key(w, "count")?;
                    write!(w, "{}", e.count)?;
                }
                Field::Files => {
                    key(w, "files")?;
                    strings(w, &mut e.files.iter().map(|&i| &self.files[i as usize]))?;
                }
                Field::Entity => {
                    key(w, "entity")?;
                    json::write_value(w, &J::opt_s(e.entity.as_deref()), level + 1, false)?;
                }
                Field::SupersededBy => {
                    key(w, "superseded_by")?;
                    json::write_value(w, &J::opt_s(e.superseded_by.as_deref()), level + 1, false)?;
                }
                Field::Supersedes => {
                    key(w, "supersedes")?;
                    let list: Vec<PyStr> = e
                        .supersedes
                        .iter()
                        .flatten()
                        .map(|t| PyStr::new(t))
                        .collect();
                    strings(w, &mut list.iter())?;
                }
                Field::Extra(i) => {
                    let (k, v) = &e.extra[i as usize];
                    json::write_string(w, k, false)?;
                    w.write_all(b": ")?;
                    json::write_value(w, v, level + 1, false)?;
                }
            }
        }
        w.write_all(b"\n")?;
        pad(w, level)?;
        w.write_all(b"}")
    }

    fn write_entries<W: Write + ?Sized>(&self, w: &mut W, level: usize) -> io::Result<()> {
        if self.entries.is_empty() {
            return w.write_all(b"{}");
        }
        w.write_all(b"{\n")?;
        for (i, e) in self.entries.iter().enumerate() {
            if i > 0 {
                w.write_all(b",\n")?;
            }
            for _ in 0..=level {
                w.write_all(b"  ")?;
            }
            json::write_string(w, &PyStr::new(&e.token), false)?;
            w.write_all(b": ")?;
            self.write_entry(w, e, level + 1)?;
        }
        w.write_all(b"\n")?;
        for _ in 0..level {
            w.write_all(b"  ")?;
        }
        w.write_all(b"}")
    }

    /// `map.json` in the Python edition's layout.
    pub fn write_map<W: Write + ?Sized>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(b"{\n  \"_schema\": ")?;
        json::write_string(w, &PyStr::new(SCHEMA), false)?;
        w.write_all(b",\n  \"key_index\": ")?;
        if self.keys.is_empty() {
            w.write_all(b"{}")?;
        } else {
            w.write_all(b"{\n")?;
            for (i, (k, eid)) in self.keys.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",\n")?;
                }
                w.write_all(b"    ")?;
                json::write_string(w, &PyStr::from_wtf8(k), false)?;
                w.write_all(b": ")?;
                json::write_string(w, &PyStr::new(&self.entries[*eid as usize].token), false)?;
            }
            w.write_all(b"\n  }")?;
        }
        w.write_all(b",\n  \"entries\": ")?;
        self.write_entries(w, 1)?;
        let small = |v: &[(String, i64)]| {
            J::Obj(v.iter().map(|(k, n)| (PyStr::new(k), J::Int(*n))).collect())
        };
        let rest: Vec<(&str, J)> = vec![
            ("counters", small(&self.counters)),
            (
                "entities",
                J::Obj(
                    self.entities
                        .iter()
                        .map(|(k, v)| (PyStr::new(k), v.clone()))
                        .collect(),
                ),
            ),
            ("entity_counters", small(&self.entity_counters)),
            (
                "nets",
                J::Obj(
                    self.nets
                        .iter()
                        .map(|(k, v)| (PyStr::new(k), J::s(v)))
                        .collect(),
                ),
            ),
        ];
        for (k, v) in rest {
            write!(w, ",\n  \"{k}\": ")?;
            json::write_value(w, &v, 1, false)?;
        }
        for (k, v) in &self.extra {
            w.write_all(b",\n  ")?;
            json::write_string(w, k, false)?;
            w.write_all(b": ")?;
            json::write_value(w, v, 1, false)?;
        }
        w.write_all(b"\n}\n")
    }

    /// `decode.json`: the entries object alone (spec 6.2).
    pub fn write_decode<W: Write + ?Sized>(&self, w: &mut W) -> io::Result<()> {
        self.write_entries(w, 0)?;
        w.write_all(b"\n")
    }

    /// `legend.json`: label -> entity id, friendly name and its tokens (spec 6.3).
    pub fn legend(&self) -> J {
        let mut out = Vec::new();
        for (eid, ent) in &self.entities {
            let aliases: Vec<&Entry> = self
                .entries
                .iter()
                .filter(|e| e.entity.as_deref() == Some(eid))
                .collect();
            let set: std::collections::HashSet<&str> =
                aliases.iter().map(|e| e.token.as_ref()).collect();
            let superseded: Vec<J> = self
                .entries
                .iter()
                .filter(|e| e.superseded_by.as_deref().is_some_and(|t| set.contains(t)))
                .map(|e| J::s(&e.token))
                .collect();
            let field = |k: &str| J::s(ent.get(k).and_then(J::as_str).unwrap_or(""));
            let label = ent
                .get("label")
                .and_then(J::as_str)
                .unwrap_or("")
                .to_string();
            let rec = Obj::new()
                .put("entity_id", J::s(eid))
                .put("pretty", field("pretty"))
                .put("type", field("type"))
                .put("notes", field("notes"))
                .put(
                    "aliases",
                    J::Arr(aliases.iter().map(|e| J::s(&e.token)).collect()),
                )
                .put("superseded_aliases", J::Arr(superseded))
                .build();
            out.push((PyStr::new(&label), rec));
        }
        J::Obj(out)
    }

    // ------------------------------------------------------------ reading

    /// Load a `map.json`. Rejects any `_schema` other than `piiscrub-vault/1`.
    /// With `allow_decode`, a `decode.json` (the entries object alone) is read too.
    pub fn load(data: &[u8], allow_decode: bool) -> Result<Vault, String> {
        let mut v = Vault::new();
        let mut pending = Vec::new();
        let mut schema = None;
        let mut de = serde_json::Deserializer::from_slice(data);
        VaultSeed {
            v: &mut v,
            pending: &mut pending,
            schema: &mut schema,
            decode: allow_decode,
        }
        .deserialize(&mut de)
        .map_err(|e| e.to_string())?;
        de.end().map_err(|e| e.to_string())?;
        match schema.as_deref() {
            Some(SCHEMA) => {}
            None if allow_decode => {}
            other => {
                return Err(format!(
                    "unsupported vault schema: {}",
                    other.unwrap_or("none")
                ));
            }
        }
        for (k, tok) in pending {
            if !crate::engine::is_token(&tok) {
                // it names an entry left out above, or no entry at all
                v.ignored += 1;
                continue;
            }
            let eid = v
                .token_id(&tok)
                .ok_or_else(|| format!("key_index names unknown token {tok}"))?;
            v.add_key(k.into_vec(), eid);
        }
        for i in 0..v.entries.len() {
            v.index_canonical(i as Eid);
        }
        Ok(v)
    }
}

struct VaultSeed<'a> {
    v: &'a mut Vault,
    pending: &'a mut Vec<(Box<[u8]>, Box<str>)>,
    schema: &'a mut Option<String>,
    decode: bool,
}

impl<'de> DeserializeSeed<'de> for VaultSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

fn pairs<'de, A: MapAccess<'de>, V: de::Deserialize<'de>>(
    mut a: A,
) -> Result<Vec<(String, V)>, A::Error> {
    let mut out = Vec::new();
    while let Some(k) = a.next_key::<String>()? {
        out.push((k, a.next_value::<V>()?));
    }
    Ok(out)
}

macro_rules! map_of {
    ($name:ident, $v:ty) => {
        struct $name;
        impl<'de> DeserializeSeed<'de> for $name {
            type Value = Vec<(String, $v)>;
            fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                d.deserialize_map(self)
            }
        }
        impl<'de> Visitor<'de> for $name {
            type Value = Vec<(String, $v)>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
                pairs(a)
            }
        }
    };
}
map_of!(IntMap, i64);
map_of!(StrMap, String);
map_of!(JMap, J);

impl<'de> Visitor<'de> for VaultSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a vault map object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while let Some(k) = a.next_key::<PyStr>()? {
            match k.as_wtf8() {
                b"_schema" => *self.schema = Some(a.next_value::<String>()?),
                b"key_index" => a.next_value_seed(KeyIndexSeed(self.pending))?,
                b"entries" => a.next_value_seed(EntriesSeed(self.v))?,
                b"counters" => {
                    self.v.counters = a.next_value_seed(IntMap)?;
                    self.v.counter_lookup = self
                        .v
                        .counters
                        .iter()
                        .enumerate()
                        .map(|(i, (k, _))| (k.clone(), i))
                        .collect();
                }
                b"entities" => {
                    self.v.entities = a.next_value_seed(JMap)?;
                    self.v.entity_lookup = self
                        .v
                        .entities
                        .iter()
                        .enumerate()
                        .map(|(i, (k, _))| (k.clone(), i))
                        .collect();
                }
                b"entity_counters" => self.v.entity_counters = a.next_value_seed(IntMap)?,
                b"nets" => {
                    self.v.nets = a.next_value_seed(StrMap)?;
                    self.v.net_lookup = self
                        .v
                        .nets
                        .iter()
                        .enumerate()
                        .map(|(i, (k, _))| (k.clone(), i))
                        .collect();
                }
                key if self.decode && key.starts_with(b"<") && !engine::is_token(&k.lossy()) => {
                    // a key that is not a token can never stand in an output: left out
                    a.next_value::<de::IgnoredAny>()?;
                    self.v.ignored += 1;
                }
                key if self.decode && key.starts_with(b"<") => {
                    let mut e = a.next_value_seed(EntrySeed(self.v))?;
                    let tok = k.lossy();
                    let eid = self.v.entries.len() as Eid;
                    self.v.by_token.insert(hashindex::hash(tok.as_bytes()), eid);
                    e.token = tok.into();
                    self.v.entries.push(e);
                }
                _ => {
                    let v = a.next_value::<J>()?;
                    self.v.extra.push((k, v));
                }
            }
        }
        Ok(())
    }
}

struct KeyIndexSeed<'a>(&'a mut Vec<(Box<[u8]>, Box<str>)>);

impl<'de> DeserializeSeed<'de> for KeyIndexSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for KeyIndexSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("the key_index object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while let Some(k) = a.next_key::<PyStr>()? {
            let tok = a.next_value::<String>()?;
            self.0.push((k.as_wtf8().into(), tok.into()));
        }
        Ok(())
    }
}

struct EntriesSeed<'a>(&'a mut Vault);

impl<'de> DeserializeSeed<'de> for EntriesSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EntriesSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("the entries object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while let Some(tok) = a.next_key::<String>()? {
            if !engine::is_token(&tok) {
                // a key that is not a token can never stand in an output, and using its
                // entry as a known value would write that key into the copy: left out,
                // as reconcile and reverse leave it (the caller warns, with the count)
                a.next_value::<de::IgnoredAny>()?;
                self.0.ignored += 1;
                continue;
            }
            let mut e = a.next_value_seed(EntrySeed(self.0))?;
            if self.0.token_id(&tok).is_some() {
                return Err(de::Error::custom("an entry token appears twice"));
            }
            let eid = self.0.entries.len() as Eid;
            self.0.by_token.insert(hashindex::hash(tok.as_bytes()), eid);
            e.token = tok.into();
            self.0.entries.push(e);
        }
        Ok(())
    }
}

struct EntrySeed<'a>(&'a mut Vault);

impl<'de> DeserializeSeed<'de> for EntrySeed<'_> {
    type Value = Entry;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Entry, D::Error> {
        d.deserialize_map(self)
    }
}

struct FilesSeed<'a>(&'a mut Vault);

impl<'de> DeserializeSeed<'de> for FilesSeed<'_> {
    type Value = Vec<u32>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Vec<u32>, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for FilesSeed<'_> {
    type Value = Vec<u32>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list of file names")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Vec<u32>, A::Error> {
        let mut out = Vec::new();
        while let Some(p) = a.next_element::<PyStr>()? {
            out.push(self.0.file_id(&p));
        }
        Ok(out)
    }
}

impl<'de> Visitor<'de> for EntrySeed<'_> {
    type Value = Entry;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an entry object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Entry, A::Error> {
        let mut e = Entry {
            token: "".into(),
            original: PyStr::default(),
            cat: 0,
            count: 0,
            files: Vec::new(),
            entity: None,
            superseded_by: None,
            supersedes: None,
            extra: Vec::new(),
            layout: None,
        };
        let mut order = Vec::new();
        let (mut has_orig, mut has_cat) = (false, false);
        while let Some(k) = a.next_key::<PyStr>()? {
            let f = match k.as_wtf8() {
                b"original" => {
                    e.original = a.next_value()?;
                    has_orig = true;
                    Field::Original
                }
                b"category" => {
                    let c: String = a.next_value()?;
                    e.cat = self.0.cat_id(&c);
                    has_cat = true;
                    Field::Category
                }
                b"count" => {
                    e.count = a.next_value()?;
                    Field::Count
                }
                b"files" => {
                    e.files = a.next_value_seed(FilesSeed(self.0))?;
                    Field::Files
                }
                b"entity" => {
                    e.entity = a.next_value::<Option<String>>()?.map(Into::into);
                    Field::Entity
                }
                b"superseded_by" => {
                    e.superseded_by = Some(a.next_value::<String>()?.into());
                    Field::SupersededBy
                }
                b"supersedes" => {
                    let v: Vec<String> = a.next_value()?;
                    e.supersedes = Some(v.into_iter().map(Into::into).collect());
                    Field::Supersedes
                }
                _ => {
                    let v = a.next_value::<J>()?;
                    e.extra.push((k, v));
                    Field::Extra((e.extra.len() - 1) as u16)
                }
            };
            order.push(f);
        }
        if !has_orig || !has_cat {
            return Err(de::Error::custom("an entry lacks its original or category"));
        }
        if order != e.fields() {
            e.layout = Some(order.into());
        }
        Ok(e)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_ipv6_identifier_uses_the_token_the_python_edition_gave_it() {
        // R7: the Python edition keyed a compressed IPv6 identifier with prefix HOST
        let mut v = Vault::new();
        v.register_entity("dev1", "device", "", "");
        let host = v.resolve_entity("dev1", "HOST", "host", "2001:db8::1");
        assert_eq!(
            v.resolve_entity("dev1", "IPV6", "ipv6", "2001:DB8::1"),
            host
        );
        assert_eq!(&*v.entries[host as usize].token, "<DEV0001.HOST_1>");
        // with no such key a new IPv6 entity token is minted
        let other = v.resolve_entity("dev1", "IPV6", "ipv6", "2001:db8::2");
        assert_eq!(&*v.entries[other as usize].token, "<DEV0001.IPV6_1>");
    }

    use super::*;

    #[test]
    fn round_trip_and_mint() {
        let mut v = Vault::new();
        let a = v.resolve_plain("ipv4", "IP", "10.0.0.5", false);
        let f = PyStr::new("a.log");
        let fid = v.file_id(&f);
        v.add_use(a, fid, 2);
        let b = v.resolve_plain("ipv4", "IP", "010.000.000.005", false);
        assert_eq!(a, b);
        let mut out = Vec::new();
        v.write_map(&mut out).unwrap();
        let back = Vault::load(&out, false).unwrap();
        let mut out2 = Vec::new();
        back.write_map(&mut out2).unwrap();
        assert_eq!(out, out2);
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("\"C\\u0000ipv4\\u000010.0.0.5\": \"<IP_1>\"")
        );
    }

    #[test]
    fn rule_three_links_a_new_spelling_to_the_first_equivalent_entry() {
        let old = "{\n  \"_schema\": \"piiscrub-vault/1\",\n  \"key_index\": {\n    \"C\\u0000mac\\u0000aa-bb-cc-dd-ee-0f\": \"<MAC_1>\"\n  },\n  \"entries\": {\n    \"<MAC_1>\": {\n      \"original\": \"AA-BB-CC-DD-EE-0F\",\n      \"category\": \"mac\",\n      \"count\": 1,\n      \"files\": [],\n      \"entity\": null\n    }\n  },\n  \"counters\": {\n    \"MAC\": 1\n  },\n  \"entities\": {},\n  \"entity_counters\": {},\n  \"nets\": {}\n}\n";
        let mut v = Vault::load(old.as_bytes(), false).unwrap();
        let e = v.resolve_plain("mac", "MAC", "aabb.ccdd.ee0f", true);
        assert_eq!(&*v.entries[e as usize].token, "<MAC_1>");
        let mut out = Vec::new();
        v.write_map(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("\"C\\u0000mac\\u0000aa:bb:cc:dd:ee:0f\": \"<MAC_1>\""),
            "{text}"
        );
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn entries_whose_key_is_not_a_token_are_left_out_and_counted() {
        // a map, then a decode map, each with one good entry and two damaged keys, and
        // a key_index line naming one of them
        let map = r#"{"_schema": "piiscrub-vault/1",
            "entries": {
              "<": {"original": "zebra-host-77", "category": "hostname"},
              "<IP_1>": {"original": "10.1.2.3", "category": "ipv4"},
              "IP_2": {"original": "10.1.2.4", "category": "ipv4"}
            },
            "key_index": {"C\u0000hostname\u0000zebra-host-77": "<",
                          "C\u0000ipv4\u000010.1.2.3": "<IP_1>"}}"#;
        let v = Vault::load(map.as_bytes(), false).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v.ignored, 3);
        assert!(v.token_id("<IP_1>").is_some());
        let mut out = Vec::new();
        v.write_map(&mut out).unwrap();
        let saved = String::from_utf8(out).unwrap();
        assert!(
            !saved.contains("zebra") && !saved.contains("10.1.2.4"),
            "{saved}"
        );
        let back = Vault::load(saved.as_bytes(), false).unwrap();
        assert_eq!((back.len(), back.ignored), (1, 0));
        let decode = r#"{"<": {"original": "zebra-host-77", "category": "hostname"},
            "<<": {"original": "x", "category": "hostname"},
            "<IP_1>": {"original": "10.1.2.3", "category": "ipv4"}}"#;
        let d = Vault::load(decode.as_bytes(), true).unwrap();
        assert_eq!((d.len(), d.ignored), (1, 2));
    }

    #[test]
    fn supersession_and_key_order_are_kept() {
        let mut v = Vault::new();
        let plain = v.resolve_plain("ipv4", "IP", "10.0.0.5", false);
        v.register_entity("sw1", "device", "Core", "");
        v.link_identifier("10.0.0.5", "ipv4", "IP", "sw1");
        assert_eq!(
            v.entries[plain as usize].superseded_by.as_deref(),
            Some("<DEV0001.IP_1>")
        );
        assert_eq!(v.current(plain), v.token_id("<DEV0001.IP_1>").unwrap());
        let mut out = Vec::new();
        v.write_map(&mut out).unwrap();
        let back = Vault::load(&out, false).unwrap();
        let mut again = Vec::new();
        back.write_map(&mut again).unwrap();
        assert_eq!(out, again);
        // an entry whose keys come in another order keeps that order
        let odd = "{\n  \"<IP_1>\": {\n    \"category\": \"ipv4\",\n    \"original\": \"10.0.0.5\",\n    \"note\": 1\n  }\n}\n";
        let d = Vault::load(odd.as_bytes(), true).unwrap();
        let mut w = Vec::new();
        d.write_decode(&mut w).unwrap();
        assert_eq!(String::from_utf8(w).unwrap(), odd);
    }

    #[test]
    fn rejects_other_schema() {
        assert!(Vault::load(b"{\"_schema\": \"other/9\", \"entries\": {}}", false).is_err());
    }
}
