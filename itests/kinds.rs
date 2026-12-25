//! Files of the kinds the tool reads beside plain text, for more than one test program.

use std::io::Write;
use std::path::Path;

/// `v` as the text of a JSON string, with every character of `also` as `\uXXXX`.
pub fn js(v: &str, also: &dyn Fn(char) -> bool, upper: bool) -> String {
    let mut out = String::new();
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if also(c) => {
                for u in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&if upper {
                        format!("\\u{u:04X}")
                    } else {
                        format!("\\u{u:04x}")
                    });
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn plain(v: &str) -> String {
    js(v, &|_| false, false)
}

pub fn tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (n, data) in members {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, n, *data).unwrap();
    }
    b.into_inner().unwrap()
}

/// A capture with one UDP packet for each text, in a JSON payload.
pub fn capture(texts: &[String]) -> Vec<u8> {
    let mut out = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    for t in texts {
        // printable text only is shown, so what is not ASCII is given as escapes
        let t = js_ascii(t);
        let payload = format!("{{\"u\":\"{t}\"}}");
        let udp = 8 + payload.len();
        let mut f = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0];
        f.extend(((20 + udp) as u16).to_be_bytes());
        f.extend([
            0, 1, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1, 0x30, 0x39, 0x30, 0x3a,
        ]);
        f.extend((udp as u16).to_be_bytes());
        f.extend([0, 0]);
        f.extend(payload.as_bytes());
        out.extend([0; 8]);
        out.extend((f.len() as u32).to_le_bytes());
        out.extend((f.len() as u32).to_le_bytes());
        out.extend(f);
    }
    out
}

fn js_ascii(t: &str) -> String {
    let mut out = String::new();
    for c in t.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for u in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

pub fn database(p: &Path, texts: &[String]) {
    let db = rusqlite::Connection::open(p).unwrap();
    db.execute_batch("create table t (n integer, doc text)")
        .unwrap();
    for (n, t) in texts.iter().enumerate() {
        db.execute(
            "insert into t values (?1, ?2)",
            (n as i64, format!("{{\"u\":\"{t}\"}}")),
        )
        .unwrap();
    }
}

pub fn workbook(texts: &[String]) -> Vec<u8> {
    let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let xml = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;");
    let mut sheet = String::from(
        "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>",
    );
    for (n, t) in texts.iter().enumerate() {
        sheet.push_str(&format!(
            "<row r=\"{0}\"><c r=\"A{0}\" t=\"inlineStr\"><is><t>{{\"u\":\"{1}\"}}</t></is></c></row>",
            n + 1,
            xml(t)
        ));
    }
    sheet.push_str("</sheetData></worksheet>");
    let parts = [
        (
            "[Content_Types].xml",
            "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"
                .to_string(),
        ),
        (
            "_rels/.rels",
            format!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"r1\" Type=\"{rel}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
            ),
        ),
        (
            "xl/workbook.xml",
            format!(
                "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"{rel}\"><sheets><sheet name=\"S\" sheetId=\"1\" r:id=\"r1\"/></sheets></workbook>"
            ),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            format!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"r1\" Type=\"{rel}/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>"
            ),
        ),
        ("xl/worksheets/sheet1.xml", sheet),
    ];
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in parts {
        w.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}
