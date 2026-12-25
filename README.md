# PII Scrubber, Rust edition (piiscrub-rs)

A tool that allows you to accurately strip out the data you want stripped out, and warns you if it's not able to.

## Limits: what to know before you share a copy

Passwords in plain text can be written in ways this tool misses. Check the places listed, and look through the copy before you share it.

- Names of people, sites and devices are found only if you list them.
- Passwords, tokens and logins are found after a key word and `=` or `:`, such as `password=`. Unusual spellings can be missed; the report lists the file and line of the places that look like it.
- `PASS` means that no value the tool recognised is left. It does not prove that the copy holds nothing private.
- Files the tool cannot read are left out of the copy and listed. They are never copied as they are.

The full list is under [Limits](#limits-what-it-does-not-look-for-unless-you-list-it).

## What this is

This is the Rust edition of PII Scrubber, a local pseudonymiser for folders of logs and other text files. It replaces every identifying value it finds with a stable token such as `<IP_3>` or `<DEV0001.HOST_1>`, keeps the real values in a decode map that stays with you, and can put them back later. It makes no network calls.

The Python edition (`piiscrub`, run as `python3 -m piiscrub`) stays live and is offered alongside this one. Both read and write the same map and vault format, and the two programs have different names so they can sit on one machine.

This build reads plain-text files; `.csv`, `.json` and `.jsonl` files, field by field, written back in their own format; packet captures (`.pcap`, `.pcapng`, `.cap`), Word and PowerPoint files (`.docx`, `.pptx`) and SQLite databases (`.db`, `.sqlite`, `.sqlite3`), which become a scrubbed text file named after the source with `.txt` added; Excel files (`.xlsx`), which become a scrubbed `.csv`; and archives (zip, tar and single compressed files), which are repacked with every member treated the same way. Any other binary file is left out of the copy and listed, never copied.

## Status

An early version, 0.1.0. It is built and tested on Linux. The Windows programs are cross-built and have not been run on a real Windows PC yet.

## Two editions

The [Python edition](https://github.com/NerdBase-by-Stark/pii-scrubber) needs nothing but Python's standard library. This one is a single program and runs faster: a mixed folder of 18 MB took about 2 s here and 16 s with the Python edition, on the same ARM64 Linux computer with one worker. This edition also recognises passwords and logins that the Python edition does not. Both read and write the same map and vault format, so pick the one your company allows.

## Use

```
piiscrub-rs scan    SOURCE            [options]   # dry run: what would be replaced
piiscrub-rs strip   SOURCE TARGET     [options]   # write the stripped copy, then verify it
piiscrub-rs verify  TARGET [--map M]  [options]   # check a copy for anything left in clear
piiscrub-rs reverse IN OUT --map MAP              # put the real values back into a file or a folder
piiscrub-rs reconcile IN OUT --map MAP            # rewrite a delivered copy to the current tokens
piiscrub-rs --token-guide                         # a note telling a model how to read the tokens
piiscrub-rs --selftest
```

`strip --out-format csv` or `jsonl` writes one record per line instead of the text mirror (`--profile llm` does that with JSONL and structured tokens), and `--emit-entities` writes a starter entity table into the sensitive folder.

By default the decode map, the report and the manifest go into `SOURCE/_pii/`, which only you can read. `--pii-dir DIR` puts them somewhere else, and `--project DIR` keeps one map across runs so a value gets the same token every time.

`TARGET` may be a folder that already holds files: a file with the name of an output is replaced, and `verify` covers everything that stays (on Windows, all but alternate data streams: see the limits below). It lists the places to check too, but it knows which values you chose to leave (the allowlist, a detector that is off) only when you give it the same `--config`, `--project`, `--profile`, `--enable` and `--disable` as the strip; without them it lists those as well. And where a key word was itself replaced, because the tree gives it as a value somewhere (`POSTGRES_PASSWORD=password`), `strip` names its token (`check after "<SECRET_1>"`), but `verify` can do that only with `--map` or `--project`; without the map it leaves such a place out. The list names at most 10 places of one file and then counts the others (`app.log: 534 more places`), and ends after 200 lines with the number of places and files it does not show. In a copy written as records (`--out-format`, `--profile llm`) the number `strip` gives is the record's field `n`, which is the line in the text it came from, or `packet` for a capture, which is the packet's place in it; `verify` reads a `jsonl` copy the same way, but a `csv` copy only as the file it is: its line is that of the file, one more than `n` or further on, and a key word at the end of a record is listed whatever follows it. The list does not name a password that stands further from its key word, such as in the next cell of a table or two lines below. If an output cannot be placed there (a folder has the output's name, a file has the name of its folder, the folder cannot be written to), the run stops with exit 1 before anything is published and leaves the target and the vault as they were.

`strip --jobs N` (1 to 64, default 1) reads files with N worker threads. The copy, the map, the reports, the messages and the exit code are the same as with one. A number above the cores the run may use, or above what its limit on open files has room for, is lowered, with a warning. More workers use more memory: allow up to N times what one worker uses. It helps with many plain text files: on the test box four workers made a tree of small logs 2 to 3.5 times as fast, a tree of 800 KB logs about 3 times, logs of JSON full of escapes about 3 times, and a tree of mixed file types 1.5 to 1.8 times. One very large file gains almost nothing, because its text is still read from start to end by one worker. Files with fields (CSV, JSON), captures, Office files, databases and archives are still read one at a time; only the checking of their scrubbed text is shared out. The questions to a model (`--llm`) are not shared out either.

Exit codes: 0 done and verified, 1 error, 2 usage error, 3 vault locked, 10 verify found something, 12 done and verified but something was left out (listed in `_WITHHELD.txt` in the copy and in the report), 130 interrupted.

Two names that come out the same get `.dup1`, `.dup2` and so on at the end, with a warning. Every command reads such a file by the ending before it, so `site.zip.dup1` is still an archive.

The folder `_pii` in the source is the tool's own and is skipped. A file of that name is left out and listed.

## Building

```
cargo build --release --locked
cargo test --locked
```

The program is `target/release/piiscrub-rs`. [DESIGN.md](DESIGN.md) explains how it is organised.

## Config file and custom rules

`--config FILE` reads a TOML file; with `--project DIR` and no `--config`, `DIR/piiscrub.toml` is used if it exists. A config written for the Python edition loads unchanged, except for custom rules that use look-around (below). The keys are the Python edition's: `[detectors] enable` and `disable`, `allowlist`, `denylist`, `include`, `exclude`, `max_bytes`, `alias_style`, `keep_wellknown`, `[extract]`, and two that only this edition knows, `extra_tlds` and `keep_syslog_pairs`. An unknown key or a rule that does not compile stops the run before any file is read.

The tool does not recognise names it has no shape for: device names, site codes, serial numbers, people's names. The entity table (`--entities`), the `denylist` and custom rules are how you list them.

```
denylist = ["Example-Plant", "Ops Room 4"]

[[custom]]
name = "serial"
value = "SN-[0-9]+"            # a regex; type = "literal" for plain text

[[custom]]
name = "asset"
value = "asset=(?P<pii>[A-Z0-9]+)"   # only the group named pii is replaced
```

Custom regex rules use the syntax of Rust's `regex` crate. `\w`, `\d`, `\s` and `\b` mean ASCII letters, digits and spaces only. There is no look-ahead, no look-behind and no back-reference: a rule that uses one stops the run at start-up with an error that names the rule. Rewrite it by matching the surrounding text and putting the part to replace in a group named `pii`:

| Python edition rule | Rewrite for this edition |
|---|---|
| `(?<=serial=)[0-9]+` | `serial=(?P<pii>[0-9]+)` |
| `(?<=user: )\w+` | `user: (?P<pii>\w+)` |
| `SN-[0-9]+(?= )` | `(?P<pii>SN-[0-9]+) ` |
| `(?<![<{])\bSN-[0-9]+` | `\bSN-[0-9]+` |

The last row is the look-behind Python users added only to keep a rule from matching inside a token such as `<SN_1>`. This edition never matches inside a token, so the look-behind can simply be dropped.

A rule with no length bound (`*`, `+` or `{n,}`) is fine for files of any size as long as it cannot match a line break; a rule that can (for example one using `\s` or `[^"]`) makes the tool hold a file whole, up to the limit stated above.

## The optional LLM second pass (piiscrub-rs-llm)

`piiscrub-rs-llm` is the same program with one addition: `strip --llm` asks a language model to look over the already-scrubbed text for values the detectors missed. The model only sees text after every value the tool knows has been replaced, also where a file writes it with JSON escapes or doubled quotes, and it only flags: each value it names is checked against the text, gets an `<LLM_n>` token in the map and is replaced everywhere from then on, in later runs and in `verify` too. `piiscrub-rs` holds no network code at all, and without `--llm` the `piiscrub-rs-llm` program gives the same output and makes no network call either.

```
piiscrub-rs-llm strip SOURCE TARGET --llm --llm-model NAME [--llm-endpoint URL]
                [--llm-provider ollama|openai|anthropic] [--llm-key-env VAR] [--llm-strict]
```

The endpoint defaults to `http://127.0.0.1:11434`, a local Ollama. An endpoint that is not this machine is refused unless `--allow-cloud` is given. When the provider needs a key, it is read only from the environment variable named by `--llm-key-env` (default `PIISCRUB_LLM_KEY`), never from an option or the config file. If a model call fails, the pass stops and the run warns and keeps the detectors' result; with `--llm-strict` it exits 11.

Build it by itself, so the standard program is never built with network code:

```
cargo build --release --locked --features llm --bin piiscrub-rs-llm
```

## Windows (piiscrub-rs.exe, piiscrub-rs-llm.exe, piiscrub-rs-gui.exe)

The Windows programs are cross-built on Linux with the Zig toolchain, installed for one user inside this project (`work/toolchains/`), with no sudo:

```
tools/windows-toolchain.sh   # once: Zig 0.17.1, the Rust Windows target, cargo-zigbuild
tools/build-windows.sh       # target/x86_64-pc-windows-gnu/release/: piiscrub-rs.exe, piiscrub-rs-llm.exe and piiscrub-rs-gui.exe
```

Each is one file: no installer, no DLL beside it. On Windows the sensitive folder (`_pii`, the vault) is locked to the current user with `icacls`, as the Python edition does; if that fails, the run goes on and its summary warns you to protect the folder by hand. A folder `reverse` is different: its output holds real values, so if that folder cannot be made private (a FAT or exFAT stick, some network shares) it stops and restores nothing; give it a folder on an NTFS drive. A file or folder name that Windows cannot hold (such as `CON`, a name ending in a dot, or one with `:`) is left out with reason `name`.

The programs are not signed yet. On first run Windows SmartScreen may warn; to clear it, right-click the `.exe`, choose **Properties**, tick **Unblock**, then OK.

## The window (piiscrub-rs-gui)

`piiscrub-rs-gui` is a window that does everything `piiscrub-rs` does: Scan, Strip, Verify, Reverse (a file, a folder or pasted text), Reconcile, Self-test and Token guide, with a control for every option each command takes. It runs the same code as the command line, so the copy, the map, the reports, the summary and the exit code are the same. It shows progress, lets you cancel a run (a cancelled run stops as Ctrl+C does: nothing unverified stays in the copy and the vault map is unchanged), says what the exit code means, lists what was left out and why, and opens the report in your browser. Reversed pasted text is shown under a warning and written to disk only if you save it. The AI second pass is not in the window; it is only in `piiscrub-rs-llm`.

```
piiscrub-rs-gui                                          # open the window
piiscrub-rs-gui --headless REQUEST.json --result RESULT.json   # run one form without a window
```

Build it by itself, so the other programs are never built with the window toolkit:

```
cargo build --release --locked --features gui --bin piiscrub-rs-gui
```

## Limits: what it does not look for unless you list it

Passwords in plain text can be written in ways this tool misses. Check the places listed, and look through the copy before you share it.

- Bare host names, site codes, serial numbers and people's names are not recognised unless they are listed in the entity table or the denylist, or matched by a custom rule.
- A password, token or login is recognised only when it follows a keyword and = or : (such as password=...); a credential written another way, for example after a space or inside a URL the URL detector does not see, needs a custom rule. An unquoted value ends at white space or at one of , ; & " ' < > ) ] } { [ |, so a password holding one of these characters is replaced only up to it unless it is quoted; the same goes for such a character written as an escape where nothing shows that the value goes on (an escaped quote before punctuation, as in password=Qab7\"!rest, or an escaped character right after an escaped =, as in password\u003d\u0026rest). A sign that ends a sentence right after an unquoted value (one or several of . : ! ? …, or the full-width forms) is hidden with it, and the value is also learned without it: after user=ann7. the name ann7 is replaced in every other file too, under a token of its own, so one account can have two tokens. As without the sign, a word there is taken for the value: after login: failed. the word failed is replaced everywhere, unless the allowlist holds it. Not learned that way: a single character, a keyword itself (user: password: x), and the placeholder values below. A password, token or login inside a longer value that is hidden whole, as x in db_secret: redis://10.1.2.3/0?password=x, is not learned by itself, so it stays readable where another file writes it alone, without a warning; where a character that ends a value stands before its keyword (?user=app&password=x), it is learned. A quoted value with no closing quote on its line, as in a line cut short, is read as an unquoted one; a value that starts with one {, [ or | is read from the character after it, and each quoted string directly in a [ ] list after the keyword is a value when the list is on one line (a list over several lines is read only in a JSON or JSONL file read field by field). After a keyword these placeholder values are left as written: none, null, nil, true, false, yes, no, on, off, a run of *, an unquoted value with no letter or digit (such as -- or !@#$), and an empty value.
- A MAC address written as twelve hex digits with no separators (a bare MAC) is recognised only when the mac_bare detector is on (the network-gear profile turns it on) or when the same address is already in the map.
- An IPv4 address written inside an IPv6 form in hex, such as ::ffff:0a00:0005, is an ordinary IPv6 value and is not linked to the plain address.
- Timestamps are never changed. A bare 16-digit epoch-microseconds number that happens to pass the card-number check can be taken as a card number; the network-gear profile turns that detector off.
- Text that only looks like a value, such as a file name ending in a host-name ending (java.net), may be replaced: the tool errs on the safe side.
- Files the tool cannot read as text (binary files, damaged or password-protected files, and files over a size limit) are left out of the copy and listed, never copied.
- A value is written whole or its file is left out; a file is left out of the copy and listed (reason limit) when one value or line would need more than 256 MiB of text held at once: a quoted value after a keyword, or such a value's line while its closing quote has not been found; a private-key block from its BEGIN line to its END line; one line, in a run with a custom regex rule that has no length bound (it uses *, + or {n,}); or the whole file, when such a rule can also match a line break.
- In a packet capture only DNS and PTP are decoded; other protocols appear only as printable text (runs of four or more characters, at most 4,096 per packet). Packets and fragments are not put back together, so a value split across two packets can come through as two pieces that only the map can catch.
- An Office file or a database is not copied; its text is written to a new file. From an Office file that is the text, headers, footers, notes and comments of a document, the slides and their notes, or the cells of each sheet as stored, and the author names; tracked deletions, images, charts, embedded files, formulas and custom properties are not in it. From a database it is the rows of its tables, with binary data written only as its size; content still in a -wal file beside it was not read, and a warning says so. All the databases in one source file (a database on its own, or every one in an archive) may take at most 120 seconds of SQLite's time together; a file that needs longer is left out and listed (reason limit), so a slow or very busy computer can leave out a database that another run reads.
- A login is one value in any letter case: once jsmith58 is known, JSMITH58 and Jsmith58 are replaced too, with the same token, and putting the values back gives the spelling the map holds first. A login that is also an ordinary word (such as admin or backup) is therefore replaced in more places, in any letter case; the allowlist keeps such a word as written. Passwords, tokens and other secrets are matched exactly as written.
- A value the tool knows (found anywhere in the run, or held by the map, the entity table or the denylist) is also replaced where a file writes it with JSON escapes (\\, \", \/, \n and the like, \u00e9) or with the doubled quotes of CSV, and where such text is inside such text, up to four deep. Where a login, password or URL in such text holds a delimiter written as an escape (\u0026 for &, \u0029 for a closing bracket), nobody can tell whether it ends there, so what follows is hidden with it up to a space, a line break or a delimiter written as itself. A login, password or token hidden like that, or with a written \n or \t and the text after it, is also learned without what follows, so the value before the escape is replaced in every other place too. In two cases it is not: where the escape can be a backslash of the value and the part before it a domain, a folder or a word (CORP\nick, src\new, and so also user=ann\nretry later, where only ann\nretry is learned), and where the value is a single character. The other way round, a domain name that holds a digit and a lower-case letter (acme2\nick) is learned as a login and replaced everywhere. Values under a second keyword inside text hidden like that (user=ann7\nlogin=bob7) are hidden there but not learned. Any deeper, or in another code (\x41, &quot;, %40, base64), it is not recognised. A value after a tab or other blank written as an escape, between keyword and value (password:\tabc), is not found in JSON text in a log or other plain-text file: it stays readable there, and is at most listed as a place to check. Two forms are found there all the same: a value in escaped double quotes after the blank, and a tab or space written as \u0009 or \u0020. Outside JSON text a value with such a blank right after = or : is hidden, but learned only with that blank, and one with it before the = or :, in an authorization header or after Bearer stays readable; in a JSON file read field by field it is found, unless it stands in JSON text inside a string of that file. In a table cell that holds JSON text, a password after such a tab that begins with a login the tool knows (password:\tann7!x) can be hidden only in part; the place is then listed as one to check, unless one of the characters that end an unquoted value comes right after the login (ann7;x). A value on the line after its keyword is not found in any kind of file, whether the line break is a real one or a written \n, and it too is at most listed as a place to check. Three things differ there: outside JSON text a value with a written \n right after = or : is hidden, but learned only with it; a token after the word Bearer is found after a real line break; and in a JSON file read field by field a key and its value can stand on two lines. A new password, token or login whose key or value stands in escaped or doubled quotes, such as {"log":"{\"password\":\"x\"}"} in a log or ""password"":""x"" in a CSV row, is found as it would be in plain quotes, up to four deep, and ends where its string ends. Not found that way: quotes escaped in another style (\' as Python writes it), a list laid out over several lines in a text file. An authorization header is found as the plain header is when it is written as a JSON key and value ("Authorization":"Basic ..."), in plain or escaped quotes; a Basic one in a list (["Authorization","Basic ..."]), split into a name and a value ({"name":"Authorization","value":"Basic ..."}) or written with = is not. In a header only what follows Basic or Bearer, and the username of Digest, is hidden; any other scheme needs a custom rule. A number found so becomes a token without quotes, as in a plain text, so a JSON text inside that string is not valid JSON until the values are put back. A new value that no file writes plainly is also found when characters of it, or right beside it, are written as \u0041 or \/. A new value right after a written \n or \t in such text is found as after a space, also where a path may be meant (in C:\new\nlogin=ann the name ann is replaced); a custom rule sees the letter n or t there, so one that begins with \b misses it, unless the file is a JSON file read field by field. Nobody can tell whether a backslash and a letter in C:\newald are a path or a line break, so a known value that can be read there is replaced: once the login ewald is known, it becomes C:\n and a token. A path with no known value in it stays as it is. Putting the values back gives text that reads as the same value, but not always the same spelling: a letter written as \u0041, or a \/, comes back as the plain character. Outside a JSON string that the tool can recognise, such as the line msg="Depot \"North\"" or a CSV row in a log, a value comes back in its plain spelling: the value is right, but the escapes and doubled quotes that were in it are gone, so the line may read differently from the source. A value whose own backslashes all stand beside a quote or in pairs (x\\y, written x\\\\y in JSON) can come back into a JSON string with one backslash fewer, though the map holds the right value: after reverse the JSON reads x\y, without a warning. Any other backslash, as in CORP\u1234567, comes back as it was. In a CSV file whose quotes do not match, a value in the next cell can lose its keyword and stay readable.
- On Windows a file can hold a second, hidden piece of content beside what a program normally shows (an alternate data stream). This tool does not read these. It never writes one, so a new copy holds none, but a file that is already in the target can have one, and verify does not see what is in it: strip into a new or empty folder.

## Licence

MIT.
