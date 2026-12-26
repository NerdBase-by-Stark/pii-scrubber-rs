# PII Scrubber, Rust edition (piiscrub-rs)

A tool that allows you to accurately strip out the data you want stripped out, and warns you if it's not able to.

## Limits: what to know before you share a copy

Passwords in plain text can be written in ways this tool misses. Check the places listed, and look through the copy before you share it.

- **Phone numbers are not replaced unless you turn that on** (`--enable phone`).
- There is no detector for national ID numbers, dates of birth or street addresses. Dates and times are left as written, with one rare exception: a time written as a bare 16-digit number can be taken for a card number.
- Names of people, sites and devices are found only if you list them or write a custom rule that matches them. By default, two kinds are found without a list: a host name with a known ending, such as `core.example.com`, and a user name after a key word, such as `user=`.
- Passwords, tokens and logins are found after a key word and `=` or `:`, such as `password=`. Other ways of writing them can be missed. The report lists the file and line of places that look like a missed one.
- `PASS` means that no value the tool recognised is left. It does not prove that the copy holds nothing private.
- Files the tool cannot read are left out of the copy and listed. They are never copied as they are.

[What it finds](#what-it-finds) shows what is on and off by default. The full list of limits is under [Limits in full](#limits-in-full).

## What this is

PII Scrubber makes a copy of a folder of logs and other text files with the identifying values taken out, so the copy can be shared. In the copy, each value it finds is replaced by a token such as `<IP_3>` or `<DEV0001.HOST_1>`. The same value gets the same token everywhere in the copy. The real values are kept in a file called the decode map, which stays with you, and the tool can use it to put them back later.

The source folder is never changed, apart from a folder named `_pii` that the tool writes its own files into. The program makes no network calls.

It reads these kinds of file:

| Kind of file | What the copy holds |
|---|---|
| Plain text (logs, config files and the like) | The same file with values replaced. |
| `.csv`, `.json`, `.jsonl` | The same file, read field by field and written back in its own format. |
| Packet captures: `.pcap`, `.pcapng`, `.cap` | A scrubbed text file, named after the source with `.txt` added. |
| Word and PowerPoint: `.docx`, `.pptx` | A scrubbed text file, named after the source with `.txt` added. |
| Excel: `.xlsx` | A scrubbed table, named after the source with `.csv` added. |
| SQLite databases: `.db`, `.sqlite`, `.sqlite3` | A scrubbed text file, named after the source with `.txt` added. |
| Archives: `.zip`, `.tar`, compressed tar (`.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz`, `.tbz2`, `.tar.xz`, `.txz`) and single compressed files (`.gz`, `.bz2`, `.xz`) | The archive repacked, with every file inside treated as above. |

Any other binary file (a PDF, a picture, `.7z`, `.rar`, the older `.doc` and `.xls`, and so on) is left out of the copy and listed. It is never copied.

Text files must be UTF-8 or Windows-1252, or UTF-16 or UTF-32 that starts with a byte-order mark. A file in another encoding is left out and listed.

## Status

An early version, 0.1.0. It is built and tested on Linux. The Windows programs are cross-built and have not been run on a real Windows PC yet.

## Two editions

There is also a [Python edition](https://github.com/NerdBase-by-Stark/pii-scrubber) (`piiscrub`, run as `python3 -m piiscrub`). It stays live and is offered alongside this one. The two programs have different names, so both can sit on one machine, and both read and write the same map and vault format. Pick the one your company allows.

- The Python edition needs nothing but Python's standard library.
- This edition is a single program and runs faster. In one measurement, a mixed folder of 18 MB took about 2 s with this edition and 16 s with the Python edition, on the same ARM64 Linux computer with one worker.
- This edition also recognises some passwords and logins that the Python edition does not.

## Use

```
piiscrub-rs scan    SOURCE            [options]   # dry run: what would be replaced
piiscrub-rs strip   SOURCE TARGET     [options]   # write the stripped copy, then verify it
piiscrub-rs verify  TARGET [--map M]  [options]   # check a copy for values that are still readable
piiscrub-rs reverse IN OUT --map MAP              # put the real values back into a file or a folder
piiscrub-rs reconcile IN OUT --map MAP            # rewrite an earlier copy to the current tokens
piiscrub-rs --token-guide                         # a note telling a model how to read the tokens
piiscrub-rs --selftest                            # a built-in check that the program works
piiscrub-rs COMMAND --help                        # every option of one command
```

A first run usually looks like this:

```
piiscrub-rs scan  logs                 # see what would be replaced; nothing is copied
piiscrub-rs strip logs logs-to-share   # make the copy
```

Then read the report (`logs/_pii/report.html`), look through `logs-to-share`, and share only that folder.

### Where the files go

- **The copy** goes into `TARGET`. If anything was left out, the copy holds a file `_WITHHELD.txt` that lists it.
- **The decode map, the report and the manifest** go into `SOURCE/_pii/`. The decode map (`decode.json`) holds the real values: never share this folder. `--pii-dir DIR` puts these files somewhere else.
- **Keeping it private.** The tool makes `_pii` and the project folder readable by you only. If it cannot, the run goes on and prints a warning that names the folder (`could not make ... private to the current user`). The warning comes at the end, after the real values are written, and a run that stops with an error may not print it at all. So if the folder is on a drive that cannot be made private (a FAT or exFAT stick, some network shares), choose another place or protect it by hand before the first run.
- **`--project DIR`** keeps one map (`DIR/map.json`) across runs, so a value gets the same token every time. With it, the map is in the project folder and not in `_pii`; the report still goes to `_pii`. This folder is also called the vault.
- The folder `_pii` in the source is the tool's own and is skipped. A file of that name is left out and listed.

### Other output shapes

- `strip --out-format csv` or `jsonl` writes one record per line instead of a copy of each text file.
- `--profile llm` does that with JSONL, and with the `structured` token style: an address token then says which network it is in, such as `<IP_NET3_7>`.
- `--emit-entities` writes a starter entity table (`entities_starter.csv`) into the sensitive folder, for you to fill in. See [Listing your own names](#listing-your-own-names).

### Stripping into a folder that already holds files

**Use a new or empty folder, unless every copy in it was made with the same `--project`.** Without `--project`, each run numbers its tokens afresh. If files from an earlier run stay in the target, `<IP_1>` can mean one address in an old file and another in a new one. `verify` still passes, and `reverse` then puts the wrong value into the old file without a warning.

`TARGET` may be a folder that already holds files. A file with the name of an output is replaced, and `verify` covers everything that stays. (On Windows it covers all but alternate data streams: see the limits.)

If an output cannot be placed there, the run stops with exit code 1 before anything is put in the target, and leaves the target and the vault as they were. That happens when a folder has the output's name, a file has the name of its folder, or the folder cannot be written to.

This check is made before any file is moved in, and it cannot foresee everything. If moving a file in still fails, for example because a file in the target belongs to someone else, the run stops with exit code 1 and the target may hold part of the copy, with no map saved for it. After any error, do not use the target as it is, and do not run again into it, even with `--project`: the tokens in the files already there were never saved. Fix the cause, then delete the partial copy or give a new, empty folder.

### Places to check

After a run, the tool lists places where a key word such as `password` is still followed by something that was not replaced. Each line names the file, the line and the key word:

```
app.log line 3: check after "password"
```

`strip` puts the list under Warnings in the report. `verify` prints it in its summary.

- **How long the list is.** It names at most 10 places of one file and then counts the others (`app.log: 534 more places`). It ends after 200 lines with the number of places and files it does not show.
- **What it cannot list.** A password that stands further from its key word, such as in the next cell of a table or two lines below, is not listed.
- **Give `verify` the same options as `strip`.** `verify` knows which values you chose to leave (the allowlist, a detector that is off) only when you give it the same `--config`, `--project`, `--profile`, `--enable` and `--disable`. Without them it lists those places as well.
- **A key word that was itself replaced.** If the source gives a key word as a value somewhere (`POSTGRES_PASSWORD=password`), the word `password` becomes a token everywhere. `strip` then names the token (`check after "<SECRET_1>"`). `verify` can do that only with `--map` or `--project`; without the map it leaves such a place out.
- **Copies written as records** (`--out-format`, `--profile llm`). The number `strip` gives is the record's field `n`, which is the line in the text the record came from. For a capture it is `packet`, the packet's place in the capture. `verify` reads a `jsonl` copy the same way. It reads a `csv` copy only as the file it is: the line is the line of the file, which is one more than `n` or further on, and a key word at the end of a record is listed whatever follows it.

### More than one worker

`strip --jobs N` (1 to 64, default 1) reads files with N worker threads.

- The copy, the map, the reports, the messages and the exit code are the same as with one worker.
- A number above the cores the run may use, or above what its limit on open files has room for, is lowered, with a warning.
- More workers use more memory: allow up to N times what one worker uses.
- It helps most with many plain text files. In our tests on one computer, four workers made a folder of small logs 2 to 3.5 times as fast, a folder of 800 KB logs about 3 times, logs of JSON full of escapes about 3 times, and a folder of mixed file types 1.5 to 1.8 times.
- One very large file gains almost nothing, because its text is still read from start to end by one worker.
- Files with fields (CSV, JSON), captures, Office files, databases and archives are still read one at a time. Only the checking of their scrubbed text is shared out.
- The questions to a model (`--llm`) are not shared out either.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. For `strip`: the copy was written and verified, and nothing was left out. For `verify`: nothing was found. `scan` gives 0 even when files would be left out. |
| 1 | Error. |
| 2 | The command line was not valid. |
| 3 | The vault is locked: another run is using the project folder. |
| 10 | `verify` found something. Do not share the copy. |
| 11 | Only `piiscrub-rs-llm` with `--llm-strict`: a model call failed. |
| 12 | Done and verified, but something was left out. It is listed in `_WITHHELD.txt` in the copy and in the report. |
| 101 | An internal error in the program. Please report it. |
| 130 | Interrupted (Ctrl+C). |

### Two outputs with the same name

Two names that come out the same get `.dup1`, `.dup2` and so on at the end, with a warning. Every command reads such a file by the ending before it, so `site.zip.dup1` is still an archive.

### What a run prints

Each command prints a short summary in JSON, then its warnings. The fields of the `strip` summary:

| Field | Meaning |
|---|---|
| `files_processed` | Plain text files that were scrubbed. Files read in their own way (CSV, JSON, Office files and so on) are counted in the report, as `files_extracted`. |
| `files_withheld` | Files left out of the copy. |
| `members_withheld` | Files inside archives that were left out. |
| `links_skipped` | Links in the source. Links are never followed. |
| `left_out` | Everything that was left out, counted together. |
| `files_excluded` | Files skipped because of `--include` or `--exclude`. |
| `replacements` | How many times a value was replaced. |
| `entities` | Entities read from the entity table. |
| `decode_map`, `report`, `manifest` | Where those files were written. |
| `verify` | `PASS` or `FAIL`: the result of the check on the copy. |
| `no_name_list` | `true` when no entity table or denylist was used. Names are then found only by your custom rules, if you have any. |
| `files_copied_unprocessed` | Always 0. No file is copied without being read. |

`verify` prints `clean` (`true` or `false`), `leak_count`, the `leaks` it found (file, kind of value and line, never the value), and `places_to_check`. `known_value_check` says `skipped` when no `--map` or `--project` was given: the copy was then checked with the detectors only, not against the values in the map.

### The files the tool writes

| File | Where | What it is | Share it? |
|---|---|---|---|
| The copy | `TARGET` | The scrubbed files. | Yes. |
| `_WITHHELD.txt` | `TARGET` | What was left out of the copy, and why. Values the tool recognised in a file name are written as tokens; a name it did not recognise, such as a person's, stays as written. | Yes, after you have looked through it; it is part of the copy. |
| `decode.json` | `_pii` | The decode map: every token with its real value. | **Never.** |
| `report.html`, `report.json` | `_pii` | The report of a strip, as a page and as data. No real values, but real file names. | No. |
| `scan_report.html` | `_pii` | The report of a scan. | No. |
| `manifest.json` | `_pii` | One entry for each file: what was done with it, and checksums. | No. |
| `entities_starter.csv` | `_pii` | With `--emit-entities`: a table of found values for you to fill in. Real values. | **Never.** |
| `map.json` | the project folder | With `--project`: the map kept across runs. Real values. | **Never.** |
| `legend.json` | the project folder | The entities and their tokens. | No. |
| `manifest_log.jsonl`, `runs/` | the project folder | A record of each run. | No. |

### Reading the copy

The reader of the copy sees a few things the tool wrote itself.

- **Tokens**, such as `<IP_3>`. In file and folder names they are written with braces: `{IP_3}`. Give the reader the note that `piiscrub-rs --token-guide` prints.
- **`_WITHHELD.txt`** lists what is missing from the copy. Each line is a path, a tab and a reason; the top of the file says what each reason means. The paths are scrubbed like the rest of the copy, so a file named after a person the tool was not told about still shows that name: look through this file too before you share.
- **Converted files.** A file made from a database, an Office file or a capture is text the tool wrote, not the original. Lines that start with `#` are the tool's own:
  - `# table: users` starts a table of a database, and `# sheet: Sales` a sheet of a workbook. The rows follow as CSV.
  - `# slide 2` and `# slide 2 notes` start a slide and its notes. `# author: ...` names an author of an Office file.
  - `<blob 3000 bytes>` stands for binary data in a database. Only its size is written.
- **Captures.** Each packet starts with a line such as `# packet 1 ts=... caplen=81 origlen=81`: its number, its time, and how many bytes were captured and sent. The lines after it give the addresses and, for DNS and PTP, what was asked or said. `payload "..."` is readable text found in the packet.
  - `# note: IPv4 fragment ..., L4 not dissected` means the packet is a later piece of a larger one. Its contents are not shown.
  - `# WARNING: ...` means the capture file is damaged or cut short at that point. What follows may be missing.

## What it finds

Each detector has a name. `--enable NAME` turns one on and `--disable NAME` turns one off; so do `[detectors] enable` and `disable` in the config file.

| Name | What it finds | Token | By default |
|---|---|---|---|
| `private_key` | A private-key block, from its BEGIN line to its END line | `<PRIVATE_KEY_n>` | on |
| `url` | Web and FTP addresses: `http://`, `https://` and `ftp://` | `<URL_n>` | on |
| `jwt` | JSON web tokens | `<JWT_n>` | on |
| `email` | Email addresses | `<EMAIL_n>` | on |
| `basic_auth` | What follows `Basic` in an authorization header | `<BASIC_n>` | on |
| `aws_key` | AWS access keys | `<AWSKEY_n>` | on |
| `google_api_key` | Google API keys | `<GAPIKEY_n>` | on |
| `bearer_token` | What follows `Bearer` | `<BEARER_n>` | on |
| `credential` | A password, token or other secret after a key word and `=` or `:` | `<SECRET_n>` | on |
| `windows_sid` | Windows security identifiers | `<SID_n>` | on |
| `uuid` | UUIDs | `<UUID_n>` | on |
| `mac` | MAC addresses written with separators | `<MAC_n>` | on |
| `ptp_clockid` | PTP clock identities | `<CLOCKID_n>` | on |
| `mac_bare` | MAC addresses written as twelve hex digits with no separators | `<MAC_n>` | **off** |
| `ipv6` | IPv6 addresses | `<IPV6_n>` | on |
| `ipv4` | IPv4 addresses | `<IP_n>` | on |
| `credit_card` | Card numbers that pass the card-number check | `<CC_n>` | on |
| `windows_user_path` | The user name in a path such as `C:\Users\name` | `<WINUSER_n>` | on |
| `phone` | Phone numbers | `<PHONE_n>` | **off** |
| `fqdn` | Host names that end in a known ending, such as `core.example.com` | `<HOST_n>` | on |
| `login` | A user name after a key word and `=` or `:`, such as `user=` | `<LOGIN_n>` | on |

With `--alias-style structured`, an address gets a more exact token, such as `<IP_NET3_7>` for an address in network 3. Well-known addresses such as `127.0.0.1` are left as written. `piiscrub-rs --token-guide` prints a short note on how to read the tokens; you can give it to a person or a model that reads the copy.

`--profile NAME` picks a ready-made set of settings:

| Profile | What it changes |
|---|---|
| `generic` | Nothing. |
| `network-gear` | Turns `mac_bare` on, and `credit_card`, `windows_user_path` and `windows_sid` off. |
| `syslog` | Reads only `*.log` and `*.txt`, and leaves syslog words such as `daemon.info` as written. |
| `windows-logs` | Reads only `*.log`, `*.txt` and `*.csv`. |
| `pcap-text` | Reads only `*.txt` and `*.csv`. |
| `llm` | Writes JSONL records and uses the `structured` token style. |

## Building

```
cargo build --release --locked
cargo test --locked
```

The program is `target/release/piiscrub-rs`. [DESIGN.md](DESIGN.md) explains how it is organised.

## Listing your own names

The tool does not recognise names it has no shape for: device names, site codes, serial numbers, people's names. There are three ways to list them.

**The denylist** is a list of words to replace wherever they stand. It goes in the config file (below).

**Custom rules** find values by a pattern. They go in the config file too.

**The entity table** says which values belong to one device, person, site or service, so their tokens share a label such as `DEV0001`. It is a CSV file given with `--entities FILE`; with `--project DIR` and no `--entities`, `DIR/entities.csv` is used if it exists.

```
id,type,pretty_name,identifiers,notes
core-switch-alpha,device,Core Switch Alpha,10.0.0.5;core-sw-01,
jsmith,person,John Smith,John Smith;jsmith58,
```

With this table, `10.0.0.5` becomes `<DEV0001.IP_1>` and `core-sw-01` becomes `<DEV0001.HOST_1>`.

- `id` and `identifiers` are needed. The identifiers are the real values, with `;` between them.
- `type` is `device`, `person`, `site` or `service`. The labels are `DEV`, `USR`, `SITE` and `SVC`.
- A row with no id or no identifiers is skipped. An identifier listed under two entities stops the run.
- The table holds real values. Keep it with the map, not with the copy.

`--emit-entities` writes a table to start from, `entities_starter.csv`, with one row for each address and host name the run found. To use it:

1. **Delete the second line**, the one that starts with `# fill`. It is an example, but the tool reads it as a real row if it stays.
2. Give each row you want an `id`, and put values that belong to one thing on one row, with `;` between them. Rows without an `id` are skipped.
3. Correct the `type`. Every row starts as `device`, also an email address.

The other way round, **the allowlist** (in the config file) is a list of words to leave as written, such as `admin`.

## Config file and custom rules

`--config FILE` reads a TOML file; with `--project DIR` and no `--config`, `DIR/piiscrub.toml` is used if it exists. A config written for the Python edition loads unchanged, except for custom rules that use look-around (below). An unknown key or a rule that does not compile stops the run before any file is read.

| Key | What it does | Default |
|---|---|---|
| `[detectors] enable`, `disable` | Lists of detector names to turn on or off. | See [What it finds](#what-it-finds). |
| `denylist` | Words to replace wherever they stand. | None. |
| `allowlist` | Words to leave as written. | None. |
| `[[custom]]` | Your own rules: `name`, `value`, and `type` (`regex` or `literal`). | None; `type` is `regex`. |
| `include`, `exclude` | File-name patterns: read only these files, or leave these out. | Every file. |
| `max_bytes` | Files larger than this many bytes are left out and listed. | No limit. |
| `alias_style` | `opaque` or `structured` tokens. | `opaque`. |
| `out_format` | `text`, `csv` or `jsonl`. | `text`. |
| `keep_wellknown` | `true` leaves well-known addresses, such as `127.0.0.1`, as written. | `true`. |
| `extra_tlds` | More host-name endings for the `fqdn` detector. Only this edition knows this key. | None. |
| `keep_syslog_pairs` | `true` leaves syslog words such as `daemon.info` as written; otherwise they are taken for host names. Only this edition knows this key. | `false`. |
| `[extract] enabled` | `false` turns every extractor off (as `--no-extract`). | `true`. |
| `[extract] disable` | Extractors to turn off: `archive`, `office`, `pcap`, `sqlite`, `structured`. | None. |
| `[extract] max_out_bytes` | The most bytes one source file may expand to. | 512 MiB. |
| `[extract] max_depth` | How deep archives may sit inside archives. | 3. |
| `[extract] max_members` | The most files inside one source file. | 50,000. |
| `stream_threshold` | Accepted so that a Python-edition config loads. It changes nothing. | None. |
| `[llm]` | Settings for `piiscrub-rs-llm`: `provider`, `endpoint`, `model`, `key_env`, `max_chars`. | See below. |

A file over one of the `[extract]` limits is left out and listed (reason `limit`).

```
denylist = ["Example-Plant", "Ops Room 4"]
allowlist = ["admin"]

[[custom]]
name = "serial"
value = "SN-[0-9]+"            # a regex; type = "literal" for plain text

[[custom]]
name = "asset"
value = "asset=(?P<pii>[A-Z0-9]+)"   # only the group named pii is replaced
```

A custom rule's token takes its name: the rule `serial` gives `<SERIAL_1>`. A denylist word gives `<DENY_1>`.

Custom regex rules use the syntax of Rust's `regex` crate. `\w`, `\d`, `\s` and `\b` mean ASCII letters, digits and spaces only. There is no look-ahead, no look-behind and no back-reference: a rule that uses one stops the run at start-up with an error that names the rule. Rewrite it by matching the surrounding text and putting the part to replace in a group named `pii`:

| Python edition rule | Rewrite for this edition |
|---|---|
| `(?<=serial=)[0-9]+` | `serial=(?P<pii>[0-9]+)` |
| `(?<=user: )\w+` | `user: (?P<pii>\w+)` |
| `SN-[0-9]+(?= )` | `(?P<pii>SN-[0-9]+) ` |
| `(?<![<{])\bSN-[0-9]+` | `\bSN-[0-9]+` |

The last row is the look-behind Python users added only to keep a rule from matching inside a token such as `<SN_1>`. This edition never matches inside a token, so the look-behind can simply be dropped.

A rule with no length bound (`*`, `+` or `{n,}`) is fine for files of any size as long as it cannot match a line break. A rule that can match one (for example one using `\s` or `[^"]`) makes the tool hold each file whole in memory. A file that would need more than 256 MiB of text held at once is then left out and listed.

## The optional LLM second pass (piiscrub-rs-llm)

`piiscrub-rs-llm` is the same program with one addition: `strip --llm` asks a language model to look over the already-scrubbed text for values the detectors missed.

- The model only sees text after every value the tool knows has been replaced, also where a file writes it with JSON escapes or doubled quotes.
- The model only flags. Each value it names is checked against the text, gets an `<LLM_n>` token in the map and is replaced everywhere from then on, in later runs and in `verify` too.
- `piiscrub-rs` holds no network code at all. Without `--llm`, the `piiscrub-rs-llm` program gives the same output and makes no network call either.

```
piiscrub-rs-llm strip SOURCE TARGET --llm --llm-model NAME [--llm-endpoint URL]
                [--llm-provider ollama|openai|anthropic] [--llm-key-env VAR]
                [--allow-cloud] [--forget-key] [--llm-strict]
```

- **Where the text goes.** The endpoint defaults to `http://127.0.0.1:11434`, a local Ollama. An endpoint that is not this machine is refused unless `--allow-cloud` is given. With `--allow-cloud`, already-scrubbed text is sent to that other machine.
- **The key.** When the provider needs a key, it is read only from the environment variable named by `--llm-key-env` (default `PIISCRUB_LLM_KEY`), never from an option or the config file. `--forget-key` keeps the key no longer than the pass needs it.
- **If a model call fails**, the pass stops, and the run warns and keeps the detectors' result. With `--llm-strict` it exits with code 11.
- **In the config file**, the `[llm]` table can set `provider`, `endpoint`, `model`, `key_env` and `max_chars` (the most characters sent in one question, default 8,000). No setting in the file turns the pass on: only `--llm` does.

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

As written, the two scripts work only on an ARM64 Linux computer: they download and use the ARM64 build of Zig. On another kind of computer, change `ZIG_HOST` and `ZIG_SHA256` in `tools/windows-toolchain.sh` and `ZIG_DIR` in `tools/build-windows.sh` first.

Each program is one file: no installer, no DLL beside it.

- **The sensitive folder** (`_pii`, the vault) is locked to the current user with `icacls`, as the Python edition does. If that fails, the run goes on and its summary warns you to protect the folder by hand.
- **Reversing a folder is stricter.** Its output holds real values, so if that folder cannot be made private (a FAT or exFAT stick, some network shares), `reverse` stops and restores nothing. Give it a folder on an NTFS drive.
- **Names Windows cannot hold.** A file or folder name that Windows cannot hold (such as `CON`, a name ending in a dot, or one with `:`) is left out with reason `name`.

The programs are not signed yet. On first run Windows SmartScreen may warn; to clear it, right-click the `.exe`, choose **Properties**, tick **Unblock**, then OK.

## The window (piiscrub-rs-gui)

`piiscrub-rs-gui` is a window that does everything `piiscrub-rs` does: Scan, Strip, Verify, Reverse (a file, a folder or pasted text), Reconcile, Self-test and Token guide, with a control for every option each command takes. It runs the same code as the command line, so the copy, the map, the reports, the summary and the exit code are the same.

- It shows progress, says what the exit code means, lists what was left out and why, and opens the report in your browser.
- You can cancel a run. A cancelled run stops as Ctrl+C does: nothing unverified stays in the copy and the vault map is unchanged.
- Reversed pasted text is shown under a warning and written to disk only if you save it.
- The AI second pass is not in the window; it is only in `piiscrub-rs-llm`.

```
piiscrub-rs-gui                                          # open the window
piiscrub-rs-gui --headless REQUEST.json --result RESULT.json   # run one form without a window
```

`--headless` is there for automated tests of the window: `REQUEST.json` holds the fields of one form, and the result is written to `RESULT.json`. Its format is described at the top of `src/gui/headless.rs`. For scripts, use `piiscrub-rs`.

Build it by itself, so the other programs are never built with the window toolkit:

```
cargo build --release --locked --features gui --bin piiscrub-rs-gui
```

## Limits in full

Passwords in plain text can be written in ways this tool misses. Check the places listed, and look through the copy before you share it.

### In short

- **Names.** Host names with no dots, site codes, serial numbers and people's names are replaced only if you list them (in the entity table or the denylist) or a custom rule matches them.
- **Phone numbers, ID numbers, dates of birth, street addresses.** Phone numbers need `--enable phone`. The others have no detector; a custom rule can find those with a fixed shape.
- **Passwords, tokens and logins.** They are found after a key word and `=` or `:`. A password after a space (`password hunter2`), on the line after its key word, or in the next cell of a table is not found. An unquoted password ends at a space or at one of `, ; & " ' < > ) ] } { [ |`, so one that holds such a character is replaced only up to it.
- **A word after a key word is taken for the value.** After `login: failed.` the word `failed` is replaced everywhere. Put such words in the allowlist.
- **Logins match in any letter case; passwords match exactly.** A login that is also an ordinary word, such as `admin`, is replaced wherever that word stands.
- **Escaped text.** A known value is also found where a file writes it with JSON escapes or CSV doubled quotes, up to four layers deep. In other codes (`\x41`, `&quot;`, `%40`, base64) it is not found.
- **Putting values back** gives the right value, but not always the same spelling of escapes and quotes around it.
- **Too much replaced.** Text that only looks like a value, such as the file name `java.net`, may be replaced. The tool errs on the safe side.
- **Bare MAC addresses** (twelve hex digits, no separators) need the `mac_bare` detector.
- **Timestamps** are left as written, unless a bare 16-digit one happens to pass the card-number check and is taken for a card number.
- **Files it cannot read** (binary, damaged, password-protected, over a size limit) are left out and listed, never copied.
- **Very long values.** A file is left out when one value or line would need more than 256 MiB of text held at once.
- **Packet captures.** Only DNS and PTP are decoded. Other protocols appear as runs of printable text, and a value split across two packets can come through in two pieces.
- **Office files and databases** are not copied; their text is written to a new file. Tracked deletions, images, charts, embedded files, formulas and custom properties are not in it.
- **Windows alternate data streams** are not read. Strip into a new or empty folder.

### The exact wording

The list below gives every limit in full detail. Every report prints the same list, word for word.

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
