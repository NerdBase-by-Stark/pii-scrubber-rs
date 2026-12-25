# How PII Scrubber (Rust edition) is put together

This is a short map for people who want to read or change the code. What the tool does and does not find is in the [README](README.md).

## The rules everything follows

1. **Nothing leaves without a check.** `strip` writes to a staging folder, checks every output against the whole map, and only then moves files into the target. A file that fails is held back and listed.
2. **What cannot be read is left out.** Such a file is listed in `_WITHHELD.txt` and in the report. It is never copied as it is.
3. **One value, one token, everywhere.** A value found in the last file is also replaced in the first. The run repeats until neither contents nor names teach it anything new.
4. **More workers change nothing but the time.** One thread makes every change to the map, and workers only read. The copy, map and exit code are the same with `--jobs 1` and `--jobs 8`.
5. **The standard program has no network code.** The optional model pass is a separate program, `piiscrub-rs-llm`.
6. **No `unsafe` code** in the library or in any of the three programs. The compiler refuses it. The parts this project uses from others are outside that rule; one of them, SQLite, is C code.

## Where things are

| Part | Files |
|---|---|
| Finding values: patterns, passwords after a key word, addresses | `src/detect.rs`, `src/notation.rs`, `src/quoted.rs` |
| Replacing them, and matching values already known | `src/engine.rs`, `src/scrub.rs`, `src/hashindex.rs` |
| Values written with escapes (JSON, CSV quotes) | `src/spelling.rs`, `src/jsontext.rs`, `src/decoded.rs`, `src/tail.rs` |
| Places that may hold a missed password | `src/to_check.rs` |
| The map and the vault | `src/vault.rs` |
| A whole run: staging, publishing, workers | `src/run.rs`, `src/run/` |
| The check, and putting values back | `src/verify.rs`, `src/rewrite.rs`, `src/revtree.rs` |
| Structured files, archives, Office and databases, captures | `src/structured.rs`, `src/archive/`, `src/extract/`, `src/pcap/` |
| The window | `src/gui/`, `src/bin/piiscrub-rs-gui/` |
| The model pass | `src/second_pass.rs`, `src/llm.rs` |
| Tests that run the program | `itests/`; unit tests stand beside the code |

## Passwords in text

Finding a password in free text is guesswork at the edges. `CORP\nick` can be a domain and a name, or a line break. More rules do not settle this, and each new one can break an older one. The rules are therefore frozen. A new one needs real text that shows the form, and a test that nothing hidden before becomes readable (`tools/fuzz_spellings.py --older OLD_PROGRAM`). For the rest, `src/to_check.rs` lists the places where a key word is still followed by something that was not replaced.

## Names in the comments

Comments cite numbers such as "spec 5.4", "ruling R36", "decision Q10" or "I-014". They point to the internal specification this program was built from, which is not published. Each comment is meant to make sense without it; if one does not, please open an issue.

## How it was made and tested

The code was written by AI agents to a written specification, under the direction of the owner, who does not write code. Other AI models reviewed each part. A separate black-box test suite of about 290 tests, not published here, was run on the final build. One of its tests, a speed limit on a very small folder, passes only some of the time. All test data is made up.
