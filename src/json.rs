//! JSON values and a writer that lays them out exactly as Python's
//! `json.dump(obj, indent=2, ensure_ascii=...)` does (spec 6.1, 2.4).

use std::io::{self, Write};

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::pystr::PyStr;

#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(PyStr),
    Arr(Vec<J>),
    Obj(Vec<(PyStr, J)>),
}

impl J {
    pub fn s(v: &str) -> J {
        J::Str(PyStr::new(v))
    }

    pub fn opt_s(v: Option<&str>) -> J {
        v.map(J::s).unwrap_or(J::Null)
    }

    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(items) => items
                .iter()
                .find(|(k, _)| k.as_wtf8() == key.as_bytes())
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => s.as_str(),
            _ => None,
        }
    }

    pub fn set(&mut self, key: &str, value: J) {
        if let J::Obj(items) = self {
            if let Some(slot) = items
                .iter_mut()
                .find(|(k, _)| k.as_wtf8() == key.as_bytes())
            {
                slot.1 = value;
            } else {
                items.push((PyStr::new(key), value));
            }
        }
    }
}

/// Small builder for objects with keys in insertion order.
#[derive(Default)]
pub struct Obj(Vec<(PyStr, J)>);

impl Obj {
    pub fn new() -> Self {
        Obj(Vec::new())
    }
    pub fn put(mut self, k: &str, v: J) -> Self {
        self.0.push((PyStr::new(k), v));
        self
    }
    pub fn push(&mut self, k: &str, v: J) {
        self.0.push((PyStr::new(k), v));
    }
    pub fn build(self) -> J {
        J::Obj(self.0)
    }
}

pub fn write_string<W: Write + ?Sized>(w: &mut W, s: &PyStr, ascii: bool) -> io::Result<()> {
    let b = s.as_wtf8();
    // most strings need no escaping at all
    if b.iter()
        .all(|&c| (0x20..0x7F).contains(&c) && c != b'"' && c != b'\\')
    {
        w.write_all(b"\"")?;
        w.write_all(b)?;
        return w.write_all(b"\"");
    }
    let mut buf = Vec::with_capacity(s.as_wtf8().len() + 2);
    buf.push(b'"');
    for cp in s.code_points() {
        match cp {
            0x22 => buf.extend_from_slice(b"\\\""),
            0x5C => buf.extend_from_slice(b"\\\\"),
            0x0A => buf.extend_from_slice(b"\\n"),
            0x0D => buf.extend_from_slice(b"\\r"),
            0x09 => buf.extend_from_slice(b"\\t"),
            0x08 => buf.extend_from_slice(b"\\b"),
            0x0C => buf.extend_from_slice(b"\\f"),
            c if c < 0x20 => buf.extend_from_slice(format!("\\u{c:04x}").as_bytes()),
            0x20..=0x7E => buf.push(cp as u8),
            0xD800..=0xDFFF => buf.extend_from_slice(format!("\\u{cp:04x}").as_bytes()),
            c if ascii => {
                if c >= 0x10000 {
                    let v = c - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    buf.extend_from_slice(format!("\\u{hi:04x}\\u{lo:04x}").as_bytes());
                } else {
                    buf.extend_from_slice(format!("\\u{c:04x}").as_bytes());
                }
            }
            c => crate::pystr::push_code_point(&mut buf, c),
        }
    }
    buf.push(b'"');
    w.write_all(&buf)
}

fn indent<W: Write + ?Sized>(w: &mut W, level: usize) -> io::Result<()> {
    for _ in 0..level {
        w.write_all(b"  ")?;
    }
    Ok(())
}

/// Write `v` at nesting `level` (the opening bracket is assumed already indented).
pub fn write_value<W: Write + ?Sized>(
    w: &mut W,
    v: &J,
    level: usize,
    ascii: bool,
) -> io::Result<()> {
    match v {
        J::Null => w.write_all(b"null"),
        J::Bool(true) => w.write_all(b"true"),
        J::Bool(false) => w.write_all(b"false"),
        J::Int(i) => write!(w, "{i}"),
        J::Float(f) => write!(w, "{}", py_float(*f)),
        J::Str(s) => write_string(w, s, ascii),
        J::Arr(items) => {
            if items.is_empty() {
                return w.write_all(b"[]");
            }
            w.write_all(b"[\n")?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",\n")?;
                }
                indent(w, level + 1)?;
                write_value(w, item, level + 1, ascii)?;
            }
            w.write_all(b"\n")?;
            indent(w, level)?;
            w.write_all(b"]")
        }
        J::Obj(items) => {
            if items.is_empty() {
                return w.write_all(b"{}");
            }
            w.write_all(b"{\n")?;
            for (i, (k, item)) in items.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",\n")?;
                }
                indent(w, level + 1)?;
                write_string(w, k, ascii)?;
                w.write_all(b": ")?;
                write_value(w, item, level + 1, ascii)?;
            }
            w.write_all(b"\n")?;
            indent(w, level)?;
            w.write_all(b"}")
        }
    }
}

/// Python-style `repr` of a float, enough for values read back from a map.
fn py_float(f: f64) -> String {
    if f.is_finite() && f == f.trunc() && f.abs() < 1e16 {
        format!("{f:.1}")
    } else {
        format!("{f}")
    }
}

/// A whole document: value plus the final newline, as the Python edition writes files.
pub fn to_file_bytes(v: &J) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, v, 0, false).expect("writing to a Vec cannot fail");
    out.push(b'\n');
    out
}

/// The document printed on stdout: two-space indent, non-ASCII escaped (spec 2.4).
pub fn to_stdout_string(v: &J) -> String {
    let mut out = Vec::new();
    write_value(&mut out, v, 0, true).expect("writing to a Vec cannot fail");
    String::from_utf8(out).expect("ASCII-only output")
}

/// Compact one-line form with `", "` and `": "` separators (Python `json.dumps` default).
pub fn to_compact_line(v: &J) -> Vec<u8> {
    fn go(out: &mut Vec<u8>, v: &J) {
        match v {
            J::Arr(items) => {
                out.push(b'[');
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b", ");
                    }
                    go(out, it);
                }
                out.push(b']');
            }
            J::Obj(items) => {
                out.push(b'{');
                for (i, (k, it)) in items.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b", ");
                    }
                    write_string(out, k, false).expect("vec");
                    out.extend_from_slice(b": ");
                    go(out, it);
                }
                out.push(b'}');
            }
            other => write_value(out, other, 0, false).expect("vec"),
        }
    }
    let mut out = Vec::new();
    go(&mut out, v);
    out
}

// ---------------------------------------------------------------- reading

/// A JSON string read as WTF-8, so a lone surrogate escape survives (spec 6.1).
impl<'de> Deserialize<'de> for PyStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PyStr;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<PyStr, E> {
                Ok(PyStr::new(v))
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<PyStr, E> {
                Ok(PyStr::from_wtf8(v))
            }
        }
        d.deserialize_bytes(V)
    }
}

impl<'de> Deserialize<'de> for J {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = J;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_unit<E>(self) -> Result<J, E> {
                Ok(J::Null)
            }
            fn visit_bool<E>(self, v: bool) -> Result<J, E> {
                Ok(J::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<J, E> {
                Ok(J::Int(v))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<J, E> {
                i64::try_from(v)
                    .map(J::Int)
                    .map_err(|_| E::custom("integer too large"))
            }
            fn visit_f64<E>(self, v: f64) -> Result<J, E> {
                Ok(J::Float(v))
            }
            fn visit_str<E>(self, v: &str) -> Result<J, E> {
                Ok(J::s(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<J, A::Error> {
                let mut items = Vec::new();
                while let Some(x) = a.next_element::<J>()? {
                    items.push(x);
                }
                Ok(J::Arr(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<J, A::Error> {
                let mut items = Vec::new();
                while let Some(k) = a.next_key::<PyStr>()? {
                    let v = a.next_value::<J>()?;
                    items.push((k, v));
                }
                Ok(J::Obj(items))
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_layout() {
        let v = Obj::new()
            .put("a", J::Arr(vec![J::s("x"), J::Int(2)]))
            .put("b", J::Obj(vec![]))
            .put("c", J::Arr(vec![]))
            .put("d", J::s("caf\u{e9}\u{0}"))
            .build();
        let got = String::from_utf8(to_file_bytes(&v)).unwrap();
        assert_eq!(
            got,
            "{\n  \"a\": [\n    \"x\",\n    2\n  ],\n  \"b\": {},\n  \"c\": [],\n  \"d\": \"caf\u{e9}\\u0000\"\n}\n"
        );
        assert!(to_stdout_string(&v).contains("caf\\u00e9"));
    }

    #[test]
    fn lone_surrogate_survives() {
        let p: PyStr = serde_json::from_slice(b"\"ab\\udce9c\"").unwrap();
        assert!(p.as_str().is_none());
        let mut out = Vec::new();
        write_string(&mut out, &p, false).unwrap();
        assert_eq!(out, b"\"ab\\udce9c\"");
    }
}
