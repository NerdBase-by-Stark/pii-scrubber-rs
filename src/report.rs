//! Reports (spec 6.6), the manifest (spec 6.5) and the headline promise (spec 2, Q10).

use std::fmt::Write as _;

use crate::json::J;

/// The tool's promise, word for word (decision Q10).
pub const PROMISE: &str = "A tool that allows you to accurately strip out the data you want stripped out, and warns you if it's not able to.";

/// What the tool does not look for unless the operator lists it (spec 4.5, 6.6, F2.10,
/// F3.5, F6.6). README.md lists the same entries word for word; a unit test keeps them equal.
pub const STATED_LIMITS: &[&str] = &[
    "Bare host names, site codes, serial numbers and people's names are not recognised unless they are listed in the entity table or the denylist, or matched by a custom rule.",
    "A password, token or login is recognised only when it follows a keyword and = or : (such as password=...); a credential written another way, for example after a space or inside a URL the URL detector does not see, needs a custom rule. An unquoted value ends at white space or at one of , ; & \" ' < > ) ] } { [ |, so a password holding one of these characters is replaced only up to it unless it is quoted; the same goes for such a character written as an escape where nothing shows that the value goes on (an escaped quote before punctuation, as in password=Qab7\\\"!rest, or an escaped character right after an escaped =, as in password\\u003d\\u0026rest). A sign that ends a sentence right after an unquoted value (one or several of . : ! ? \u{2026}, or the full-width forms) is hidden with it, and the value is also learned without it: after user=ann7. the name ann7 is replaced in every other file too, under a token of its own, so one account can have two tokens. As without the sign, a word there is taken for the value: after login: failed. the word failed is replaced everywhere, unless the allowlist holds it. Not learned that way: a single character, a keyword itself (user: password: x), and the placeholder values below. A password, token or login inside a longer value that is hidden whole, as x in db_secret: redis://10.1.2.3/0?password=x, is not learned by itself, so it stays readable where another file writes it alone, without a warning; where a character that ends a value stands before its keyword (?user=app&password=x), it is learned. A quoted value with no closing quote on its line, as in a line cut short, is read as an unquoted one; a value that starts with one {, [ or | is read from the character after it, and each quoted string directly in a [ ] list after the keyword is a value when the list is on one line (a list over several lines is read only in a JSON or JSONL file read field by field). After a keyword these placeholder values are left as written: none, null, nil, true, false, yes, no, on, off, a run of *, an unquoted value with no letter or digit (such as -- or !@#$), and an empty value.",
    "A MAC address written as twelve hex digits with no separators (a bare MAC) is recognised only when the mac_bare detector is on (the network-gear profile turns it on) or when the same address is already in the map.",
    "An IPv4 address written inside an IPv6 form in hex, such as ::ffff:0a00:0005, is an ordinary IPv6 value and is not linked to the plain address.",
    "Timestamps are never changed. A bare 16-digit epoch-microseconds number that happens to pass the card-number check can be taken as a card number; the network-gear profile turns that detector off.",
    "Text that only looks like a value, such as a file name ending in a host-name ending (java.net), may be replaced: the tool errs on the safe side.",
    "Files the tool cannot read as text (binary files, damaged or password-protected files, and files over a size limit) are left out of the copy and listed, never copied.",
    "A value is written whole or its file is left out; a file is left out of the copy and listed (reason limit) when one value or line would need more than 256 MiB of text held at once: a quoted value after a keyword, or such a value's line while its closing quote has not been found; a private-key block from its BEGIN line to its END line; one line, in a run with a custom regex rule that has no length bound (it uses *, + or {n,}); or the whole file, when such a rule can also match a line break.",
    "In a packet capture only DNS and PTP are decoded; other protocols appear only as printable text (runs of four or more characters, at most 4,096 per packet). Packets and fragments are not put back together, so a value split across two packets can come through as two pieces that only the map can catch.",
    "An Office file or a database is not copied; its text is written to a new file. From an Office file that is the text, headers, footers, notes and comments of a document, the slides and their notes, or the cells of each sheet as stored, and the author names; tracked deletions, images, charts, embedded files, formulas and custom properties are not in it. From a database it is the rows of its tables, with binary data written only as its size; content still in a -wal file beside it was not read, and a warning says so. All the databases in one source file (a database on its own, or every one in an archive) may take at most 120 seconds of SQLite's time together; a file that needs longer is left out and listed (reason limit), so a slow or very busy computer can leave out a database that another run reads.",
    "A login is one value in any letter case: once jsmith58 is known, JSMITH58 and Jsmith58 are replaced too, with the same token, and putting the values back gives the spelling the map holds first. A login that is also an ordinary word (such as admin or backup) is therefore replaced in more places, in any letter case; the allowlist keeps such a word as written. Passwords, tokens and other secrets are matched exactly as written.",
    "A value the tool knows (found anywhere in the run, or held by the map, the entity table or the denylist) is also replaced where a file writes it with JSON escapes (\\\\, \\\", \\/, \\n and the like, \\u00e9) or with the doubled quotes of CSV, and where such text is inside such text, up to four deep. Where a login, password or URL in such text holds a delimiter written as an escape (\\u0026 for &, \\u0029 for a closing bracket), nobody can tell whether it ends there, so what follows is hidden with it up to a space, a line break or a delimiter written as itself. A login, password or token hidden like that, or with a written \\n or \\t and the text after it, is also learned without what follows, so the value before the escape is replaced in every other place too. In two cases it is not: where the escape can be a backslash of the value and the part before it a domain, a folder or a word (CORP\\nick, src\\new, and so also user=ann\\nretry later, where only ann\\nretry is learned), and where the value is a single character. The other way round, a domain name that holds a digit and a lower-case letter (acme2\\nick) is learned as a login and replaced everywhere. Values under a second keyword inside text hidden like that (user=ann7\\nlogin=bob7) are hidden there but not learned. Any deeper, or in another code (\\x41, &quot;, %40, base64), it is not recognised. A value after a tab or other blank written as an escape, between keyword and value (password:\\tabc), is not found in JSON text in a log or other plain-text file: it stays readable there, and is at most listed as a place to check. Two forms are found there all the same: a value in escaped double quotes after the blank, and a tab or space written as \\u0009 or \\u0020. Outside JSON text a value with such a blank right after = or : is hidden, but learned only with that blank, and one with it before the = or :, in an authorization header or after Bearer stays readable; in a JSON file read field by field it is found, unless it stands in JSON text inside a string of that file. In a table cell that holds JSON text, a password after such a tab that begins with a login the tool knows (password:\\tann7!x) can be hidden only in part; the place is then listed as one to check, unless one of the characters that end an unquoted value comes right after the login (ann7;x). A value on the line after its keyword is not found in any kind of file, whether the line break is a real one or a written \\n, and it too is at most listed as a place to check. Three things differ there: outside JSON text a value with a written \\n right after = or : is hidden, but learned only with it; a token after the word Bearer is found after a real line break; and in a JSON file read field by field a key and its value can stand on two lines. A new password, token or login whose key or value stands in escaped or doubled quotes, such as {\"log\":\"{\\\"password\\\":\\\"x\\\"}\"} in a log or \"\"password\"\":\"\"x\"\" in a CSV row, is found as it would be in plain quotes, up to four deep, and ends where its string ends. Not found that way: quotes escaped in another style (\\' as Python writes it), a list laid out over several lines in a text file. An authorization header is found as the plain header is when it is written as a JSON key and value (\"Authorization\":\"Basic ...\"), in plain or escaped quotes; a Basic one in a list ([\"Authorization\",\"Basic ...\"]), split into a name and a value ({\"name\":\"Authorization\",\"value\":\"Basic ...\"}) or written with = is not. In a header only what follows Basic or Bearer, and the username of Digest, is hidden; any other scheme needs a custom rule. A number found so becomes a token without quotes, as in a plain text, so a JSON text inside that string is not valid JSON until the values are put back. A new value that no file writes plainly is also found when characters of it, or right beside it, are written as \\u0041 or \\/. A new value right after a written \\n or \\t in such text is found as after a space, also where a path may be meant (in C:\\new\\nlogin=ann the name ann is replaced); a custom rule sees the letter n or t there, so one that begins with \\b misses it, unless the file is a JSON file read field by field. Nobody can tell whether a backslash and a letter in C:\\newald are a path or a line break, so a known value that can be read there is replaced: once the login ewald is known, it becomes C:\\n and a token. A path with no known value in it stays as it is. Putting the values back gives text that reads as the same value, but not always the same spelling: a letter written as \\u0041, or a \\/, comes back as the plain character. Outside a JSON string that the tool can recognise, such as the line msg=\"Depot \\\"North\\\"\" or a CSV row in a log, a value comes back in its plain spelling: the value is right, but the escapes and doubled quotes that were in it are gone, so the line may read differently from the source. A value whose own backslashes all stand beside a quote or in pairs (x\\\\y, written x\\\\\\\\y in JSON) can come back into a JSON string with one backslash fewer, though the map holds the right value: after reverse the JSON reads x\\y, without a warning. Any other backslash, as in CORP\\u1234567, comes back as it was. In a CSV file whose quotes do not match, a value in the next cell can lose its keyword and stay readable.",
    "On Windows a file can hold a second, hidden piece of content beside what a program normally shows (an alternate data stream). This tool does not read these. It never writes one, so a new copy holds none, but a file that is already in the target can have one, and verify does not see what is in it: strip into a new or empty folder.",
];

/// The disclaimer beside every result (ruling R41 b); `listed` says whether places to check
/// are listed with it. README.md holds the full sentence at the top of its limits.
pub fn disclaimer(listed: bool) -> String {
    let check = if listed {
        "Check the places listed, and look"
    } else {
        "Look"
    };
    format!(
        "Passwords in plain text can be written in ways this tool misses. {check} through the copy before you share it."
    )
}

/// What the list of places is, on the page beside the disclaimer (ruling R41 c).
const PLACES: &str = "The places are listed under Warnings below. Each names a file of the copy (archive!member for one in an archive), the line (in a csv or jsonl record copy the field n, or packet for a capture) and the key word, or the token such as <SECRET_1> that stands for one, after which something was not replaced. A password further from its key word, such as in the next cell of a table or two lines below, is not listed.";

pub const NO_NAME_LIST: &str = "No entity table or denylist was used: bare device names, site codes, serial numbers and people's names cannot be detected without one.";

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The version `--version` prints; the test-faults build says so (spec 7.3).
#[cfg(feature = "test-faults")]
pub const VERSION_LINE: &str = concat!(env!("CARGO_PKG_VERSION"), "+test-faults");
#[cfg(not(feature = "test-faults"))]
pub const VERSION_LINE: &str = env!("CARGO_PKG_VERSION");

pub fn version_line() -> String {
    VERSION_LINE.to_string()
}

/// UTC now as Python's `isoformat(timespec="seconds")` writes it.
pub fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil date from days since 1970-01-01 (H. Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The run id: the timestamp written as the Python edition names run folders.
pub fn run_id(ts: &str) -> String {
    ts.replace(':', "").replace('+', "Z")
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            c => o.push(c),
        }
    }
    o
}

fn jtext(v: Option<&J>) -> String {
    match v {
        None | Some(J::Null) => "none".into(),
        Some(J::Str(s)) => s.lossy(),
        Some(J::Int(i)) => i.to_string(),
        Some(J::Bool(b)) => b.to_string(),
        Some(other) => String::from_utf8_lossy(&crate::json::to_compact_line(other)).into_owned(),
    }
}

/// One self-contained HTML page for a report: every value escaped, no outside resources.
pub fn html(rep: &J) -> String {
    let get = |k: &str| jtext(rep.get(k));
    let mode = get("mode");
    let mut h = String::new();
    let _ = write!(
        h,
        "<!doctype html><html lang=en><head><meta charset=utf-8><title>PII Scrubber report ({})</title>\n<style>\nbody{{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:62rem;padding:0 1rem;color:#1a1a1a}}\nh1{{font-size:1.35rem}} h2{{font-size:1.1rem;margin-top:1.8rem}}\ntable{{border-collapse:collapse;width:100%;margin:.5rem 0}} th,td{{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;vertical-align:top}}\nth{{background:#f2f2f2}} td.n{{text-align:right}} .promise{{font-size:1.1rem;border-left:4px solid #2a6;padding:.4rem .8rem;background:#f4fbf6}}\n.warn{{border-left:4px solid #c62;padding:.4rem .8rem;background:#fdf5ef}} .ok{{color:#176c33}} .bad{{color:#b3261e}} code{{background:#f2f2f2;padding:0 .2rem}}\n</style></head><body>\n",
        esc(&mode)
    );
    let _ = writeln!(h, "<p class=promise>{}</p>", esc(PROMISE));
    let _ = writeln!(h, "<h1>PII Scrubber report: {}</h1>", esc(&mode));
    let _ = writeln!(
        h,
        "<p class=warn>This report belongs in the sensitive folder, beside the map. It holds tokens, counts, file names and reasons, never an original value, but file names can be sensitive. It is not for sharing.</p>"
    );
    if let Some(v) = rep.get("verify").and_then(J::as_str) {
        let cls = if v == "PASS" { "ok" } else { "bad" };
        let _ = writeln!(
            h,
            "<p>Verify of the copy: <b class={cls}>{}</b></p>",
            esc(v)
        );
    }
    if let Some(d) = rep.get("disclaimer").and_then(J::as_str) {
        let _ = writeln!(h, "<p>{}</p>", esc(d));
        if d == disclaimer(true) {
            let _ = writeln!(h, "<p>{}</p>", esc(PLACES));
        }
    }
    let left = rep
        .get("left_out")
        .and_then(|v| if let J::Int(i) = v { Some(*i) } else { None })
        .unwrap_or(0);
    // a scan writes no copy: it says what a strip would do
    let scan = mode == "scan";
    if left > 0 && scan {
        let _ = writeln!(
            h,
            "<p class=warn><b>A copy would be incomplete: {left} item(s) would be left out.</b> They are listed below with the reason.</p>"
        );
    } else if left > 0 {
        let _ = writeln!(
            h,
            "<p class=warn><b>The copy is incomplete: {left} item(s) were left out.</b> They are listed below with the reason, and in <code>_WITHHELD.txt</code> in the copy.</p>"
        );
    }
    let _ = writeln!(
        h,
        "<h2>{}</h2>\n<table><tr><th>Category</th><th>Unique values</th><th>Occurrences</th></tr>",
        if scan {
            "What would be replaced"
        } else {
            "What was replaced"
        }
    );
    let mut any = false;
    if let Some(J::Obj(cats)) = rep.get("by_category") {
        for (c, v) in cats {
            any = true;
            let _ = writeln!(
                h,
                "<tr><td>{}</td><td class=n>{}</td><td class=n>{}</td></tr>",
                esc(&c.lossy()),
                esc(&jtext(v.get("unique"))),
                esc(&jtext(v.get("occurrences")))
            );
        }
    }
    if !any {
        h.push_str("<tr><td colspan=3>Nothing was found to replace.</td></tr>\n");
    }
    h.push_str("</table>\n");
    if let Some(J::Arr(x)) = rep.get("extracted")
        && !x.is_empty()
    {
        // an archive is repacked as an archive; every other kind here becomes text
        let (heading, what) = if scan {
            (
                "What would be converted or repacked",
                "These files are not copied as they are. An archive would be repacked as an archive, with every file inside it scrubbed. Any other file here would become scrubbed text under the output name, not the original file.",
            )
        } else {
            (
                "What was converted or repacked",
                "These files were not copied as they are. An archive was repacked as an archive, with every file inside it scrubbed. Any other file here became scrubbed text under the output name, not the original file.",
            )
        };
        let _ = writeln!(
            h,
            "<h2>{heading}</h2>\n<p>{what}</p>\n<table><tr><th>File</th><th>Output</th><th>Became</th><th>Replacements</th></tr>"
        );
        for e in x {
            let _ = writeln!(
                h,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td class=n>{}</td></tr>",
                esc(&jtext(e.get("file"))),
                esc(&jtext(e.get("output_file"))),
                if e.get("kind").and_then(J::as_str) == Some("repack") {
                    "a repacked archive"
                } else {
                    "scrubbed text"
                },
                esc(&jtext(e.get("replacements")))
            );
        }
        h.push_str("</table>\n");
    }
    let _ = writeln!(
        h,
        "<h2>{}</h2>\n<table><tr><th>File</th><th>Reason</th></tr>",
        if scan {
            "What would be left out, and why"
        } else {
            "What was left out, and why"
        }
    );
    let mut rows = 0;
    if let Some(J::Arr(w)) = rep.get("withheld") {
        for x in w {
            rows += 1;
            let _ = writeln!(
                h,
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                esc(&jtext(x.get("file"))),
                esc(&jtext(x.get("reason")))
            );
        }
    }
    if let Some(J::Arr(l)) = rep.get("skipped_links") {
        for x in l {
            rows += 1;
            let _ = writeln!(
                h,
                "<tr><td><code>{}</code></td><td>symlink (not followed)</td></tr>",
                esc(&jtext(Some(x)))
            );
        }
    }
    if rows == 0 {
        let _ = writeln!(
            h,
            "<tr><td colspan=2>{}</td></tr>",
            if scan {
                "Nothing would be left out."
            } else {
                "Nothing was left out."
            }
        );
    }
    h.push_str("</table>\n<p>Reasons: <b>no-extractor</b> a binary file or a type this build cannot read; <b>undecodable</b> not valid text; <b>oversize</b> over the size limit; <b>extract-failed</b> the extractor could not read it (corrupt or truncated, an archive whose structure is not plain, or a variant it does not support); <b>limit</b> a limit was reached: a value too long to place safely, or an extraction limit (expanded size, depth or members); <b>name</b> its name could not be made safe; <b>verify-failed</b> its output failed the final check; <b>symlink</b> links are never followed; <b>encrypted</b> a password-protected file, or an archive holding one; <b>unsafe-member</b> an archive member whose name or link leads outside the archive, or a device or pipe. A member of an archive is listed as <code>archive!member</code>.</p>\n");
    h.push_str("<h2>Limits: what the tool does not look for</h2>\n<ul>\n");
    for l in STATED_LIMITS {
        let _ = writeln!(h, "<li>{}</li>", esc(l));
    }
    h.push_str("</ul>\n<h2>Warnings</h2>\n<ul>\n");
    let mut nw = 0;
    if let Some(J::Arr(ws)) = rep.get("warnings") {
        for w in ws {
            nw += 1;
            let _ = writeln!(h, "<li>{}</li>", esc(&jtext(Some(w))));
        }
    }
    if nw == 0 {
        h.push_str("<li>None.</li>\n");
    }
    h.push_str("</ul>\n<h2>Run</h2>\n<table>\n");
    for k in [
        "tool",
        "version",
        "timestamp",
        "source",
        "target",
        "files_total",
        "files_processed",
        "files_extracted",
        "files_withheld",
        "members_withheld",
        "links_skipped",
        "files_excluded",
        "total_replacements",
        "partial_replacements",
        "unique_values",
        "entities",
        "config_file",
        "run_digest_sha256",
    ] {
        if rep.get(k).is_some() {
            let _ = writeln!(
                h,
                "<tr><td>{}</td><td><code>{}</code></td></tr>",
                esc(k),
                esc(&get(k))
            );
        }
    }
    h.push_str("</table>\n</body></html>\n");
    h
}

pub fn limits_json() -> J {
    J::Arr(STATED_LIMITS.iter().map(|s| J::s(s)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readme_lists_the_same_limits() {
        let readme = include_str!("../README.md");
        let first_para = readme
            .lines()
            .find(|l| !(l.starts_with('#') || l.trim().is_empty()))
            .unwrap_or("");
        assert!(
            first_para.contains(PROMISE),
            "README must open with the promise"
        );
        let limits = readme.split("\n## ").nth(1).unwrap_or("");
        assert!(limits.starts_with("Limits") && limits.contains(&disclaimer(true)));
        for l in STATED_LIMITS {
            assert!(readme.contains(l), "README lacks the stated limit: {l}");
        }
    }

    #[test]
    fn the_long_value_limit_claims_no_more_than_the_build_does() {
        // R16: eight subjects in the order of spec 4.5, the eighth being long values;
        // chunks C3 and C5 add theirs (spec 9.3, 9.6, 9.7) after the eight, and R33 the
        // login entry, R36 the one on escapes and R35 (e) the last
        assert_eq!(STATED_LIMITS.len(), 13);
        assert!(STATED_LIMITS[12].contains("alternate data stream"));
        assert!(STATED_LIMITS[11].contains("up to four deep"));
        assert!(STATED_LIMITS[8].contains("packet capture"));
        assert!(STATED_LIMITS[9].contains("An Office file or a database"));
        let long = STATED_LIMITS[7];
        assert!(!long.contains("never split"), "{long}");
        for part in [
            "256 MiB",
            "quoted value",
            "BEGIN",
            "line break",
            "reason limit",
        ] {
            assert!(long.contains(part), "{part}: {long}");
        }
    }

    #[test]
    fn html_explains_converted_files_and_their_reasons() {
        let rep = crate::json::Obj::new()
            .put("mode", J::s("strip"))
            .put("files_extracted", J::Int(1))
            .put(
                "extracted",
                J::Arr(vec![
                    crate::json::Obj::new()
                        .put("file", J::s("cap.pcap"))
                        .put("output_file", J::s("cap.pcap.txt"))
                        .put("kind", J::s("derivative"))
                        .put("replacements", J::Int(7))
                        .build(),
                ]),
            )
            .build();
        let page = html(&rep);
        assert!(page.contains("<h2>What was converted or repacked</h2>"));
        assert!(page.contains(
            "<tr><td><code>cap.pcap</code></td><td><code>cap.pcap.txt</code></td><td>scrubbed text</td><td class=n>7</td></tr>"
        ));
        // an archive stays an archive, and the page says so
        let packed = html(
            &crate::json::Obj::new()
                .put("mode", J::s("strip"))
                .put(
                    "extracted",
                    J::Arr(vec![
                        crate::json::Obj::new()
                            .put("file", J::s("a.zip"))
                            .put("output_file", J::s("a.zip"))
                            .put("kind", J::s("repack"))
                            .put("replacements", J::Int(3))
                            .build(),
                    ]),
                )
                .build(),
        );
        assert!(packed.contains(
            "<tr><td><code>a.zip</code></td><td><code>a.zip</code></td><td>a repacked archive</td><td class=n>3</td></tr>"
        ));
        assert!(page.contains("<tr><td>files_extracted</td><td><code>1</code></td></tr>"));
        assert!(page.contains("<b>extract-failed</b> the extractor could not read it"));
        assert!(page.contains("or an extraction limit"));
        // a run that converted nothing has no such section
        let none = html(&crate::json::Obj::new().put("mode", J::s("strip")).build());
        assert!(!none.contains("What was converted"));
    }

    #[test]
    fn a_scan_report_does_not_speak_of_a_copy_that_was_made() {
        let rep = |mode: &str| {
            html(
                &crate::json::Obj::new()
                    .put("mode", J::s(mode))
                    .put("left_out", J::Int(2))
                    .build(),
            )
        };
        let scan = rep("scan");
        assert!(scan.contains("A copy would be incomplete: 2 item(s) would be left out."));
        assert!(scan.contains("<h2>What would be replaced</h2>"));
        assert!(scan.contains("<h2>What would be left out, and why</h2>"));
        assert!(
            !scan.contains("What was "),
            "a scan heading in the past tense"
        );
        assert!(!scan.contains("The copy is incomplete") && !scan.contains("in the copy."));
        let strip = rep("strip");
        assert!(strip.contains("The copy is incomplete: 2 item(s) were left out."));
        assert!(strip.contains("<h2>What was replaced</h2>"));
        assert!(strip.contains("<h2>What was left out, and why</h2>"));
    }

    #[test]
    fn html_escapes_values() {
        let rep = crate::json::Obj::new().put("mode", J::s("<b>")).build();
        let page = html(&rep);
        assert!(page.contains("&lt;b&gt;"));
        assert!(!page.contains("<b>)"));
    }
}
