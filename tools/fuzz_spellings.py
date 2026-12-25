#!/usr/bin/env python3
"""Seeded fuzz of rulings R36 to R40: known values in random spellings in random kinds of file.

    python3 -I tools/fuzz_spellings.py PROGRAM SEEDS [FIRST] [--keep] [--older PROGRAM] [--jobs N]

Each seed makes a tree under work/, where values taught by detectors, the denylist, an
entity table or an earlier vault stand in JSON escapes, doubled quotes and escapes of
escapes, each beside a numbered mark, after a letter and colon, a path, a line end or a
tab, and some at the very start or end of a string. New values that only a detector can find stand among them, with ordinary characters
written as escapes at the start, in the middle and at the end, and passwords, logins and
URLs whose pieces stand between delimiters written as escapes. Files named q* hold logins,
passwords and tokens that no file writes in plain quotes (R37): under a key, after a key word,
in arrays and as numbers, in JSON inside JSON and in doubled quotes. Files named h* hold
values that are left alone, or look like one, with a login, a password or a token inside: they
start with a date, stand on the allowlist, or start with a time, a placeholder word, stars or
punctuation. Files named n* hold logins right after an escaped line break, tab or other
blank, and basic_auth headers written as a JSON key and value (R38), as documents, in raw
lines and in doubled quotes. Files named t* hold logins, passwords and tokens with escaped
text after them (R39), one to four levels deep and where nothing shows JSON; what comes before
the escape stands alone in a second file, as do the first pieces of the values with escaped
delimiters. Domain names and words before an escape that may be the value's own stand there
too, and have to stay. Files named s* hold such values with a full stop, a colon or another
sign that ends a sentence right after them, alone or before an escape (R40), and the values
without the sign stand in the second file. PROGRAM strips it, and this
file, which shares no code with it, decodes the copy itself and checks that
- no value can be read in the copy in any spelling, in contents or names,
- right after what follows each mark stands the value's own token, and nothing of the
  value is left on either side of it,
- no piece of a password, login or URL that has to be hidden can be read, and with --older
  none that this other build hides, in lines that are cut off or badly quoted too,
- of a value in escaped or doubled quotes nothing can be read, there or where a text has it
  without a key word, and what stands after its closing quote is still there,
- a CSV table in a log keeps its rows and cells,
- what was JSON is JSON after strip and after reverse, and reads the same after reverse,
- scan counts what strip replaced, and verify passes the copy,
- with --jobs, which gives strip N workers, that a strip with one worker leaves the same
  bytes in every file, the same messages and the same exit code.
Standard library only; synthetic data only.
"""
import csv, gzip, hashlib, io, json, os, random, re, shutil, sqlite3, struct, subprocess, sys, tarfile, zipfile
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# a cell may be longer than the 128 KB the csv module reads by default
csv.field_size_limit(1 << 30)
WORK = f"{ROOT}/work/fuzz-spellings-{os.getpid()}"

# (value, how a plain file teaches it or None, the letter case is ignored)
POOL = [
    ("CORP\\jdoe77", "login={}", True),
    ("CORP\\nadia5", "user={}", True),
    ("CORP\\bob5", "login={}", True),
    ("tariq_9", "login={}", True),
    ("ann.q7@example.org", "mail {} ok", True),
    ("ben.r8@example.net", "mail {} ok", True),
    ("https://srv7.example.org/u/ann?q=1", "get {} ok", False),
    ("10.44.5.9", "peer {} up", False),
    ("02:aa:bb:cc:01:13", "mac {} up", True),
    ("srv-b4.example.com", "host {} up", True),
    ("Depot \"North\"", None, True),
    ("J\u00fcrgen \u00c9toile", None, True),
    ("team-\U0001F600-red", None, True),
    ("a/b\\c \"d\", e;f", None, True),
    ("Rack 5 \" A", None, True),
    ("Quillon", None, True),
    ("Lobby 55\"", None, True),
    ("\"Quill\" stores", None, True),
    ("D:\\media\\", None, True),
    ("\u6771\u4eac\\\u5e97", None, True),
]


# what stands between a mark and its value: most end where a letter could be an escape's
BEFORE = ["", " ", "=", "(", "\n", "\t", "B:\n", "x:\n", "ab:\t", "C:\\", "C:\\new\\", "D:\\tmp\n", "C:\\new\\temp\t", "\\\\srv\\n\n", "\r\n", "Q:\r\n", "/tmp/n:\n"]
AFTER = [" ", ". ", ")", "\n", "; ", "\t", "\r\n"]


def new_value(r, k):
    """A value nothing teaches, that a detector finds: (value, what has to stand before)."""
    w = r.choice(["ned", "tess", "rob", "bea", "fay", "uma"])
    return r.choice([
        (f"{w}.new{k}@example.org", ""),
        (f"{w}{k}@example.net", ""),
        (f"10.77.{k % 250}.{r.randrange(1, 250)}", ""),
        (f"02:bb:{k % 90 + 10}:44:55:{r.randrange(10, 99)}", ""),
        (f"https://new{k}.example.org/{w}/x?a=1&b={k}", ""),
        (f"{w}-{k}.example.com", ""),
        (f"{w}_{k}z", " login="),
    ])


def escaped(r, c):
    return r.choice(["\\u%04x", "\\u%04X"]) % ord(c)


def outermost(r, t):
    return re.sub("[\ue000-\ue0ff]", lambda m: escaped(r, chr(ord(m.group()) - 0xE000)), t)


def units(c):
    b = c.encode("utf-16-be")
    return [b[i] << 8 | b[i + 1] for i in range(0, len(b), 2)]


def one_line(t):
    return t.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def ordinary(r, v):
    """v with ordinary characters written as escapes at its start, in it, at its end."""
    at = {r.choice([0, 0, len(v) // 2, len(v) - 1, r.randrange(len(v))]) for _ in range(r.randint(1, 3))}
    if r.random() < 0.1:
        at = set(range(len(v)))
    return "".join((r.choice(["\\u%04x", "\\u%04X"]) % ord(c)) if i in at else "\\/" if c == "/" and r.random() < 0.3 else c for i, c in enumerate(v))


def spell(r, v, dense):
    """v as the text of a JSON string, some characters written in ways nobody has to."""
    out = []
    for c in v:
        k = r.random()
        if k < dense:
            f = r.choice(["\\u%04x", "\\u%04X"])
            out.append("".join(f % u for u in units(c)))
        elif c in '"\\':
            out.append("\\" + c)
        elif c == "/" and k < 0.6:
            out.append("\\/")
        elif c == "\n":
            out.append("\\n")
        elif c == "\t":
            out.append("\\t")
        elif c == "\r":
            out.append("\\r")
        else:
            out.append(c)
    return "".join(out)


class Tree:
    def __init__(self, r, values):
        # each mark: the value, what stands between them, what comes after; `new` holds those
        # of values nothing teaches
        self.r, self.values, self.marks, self.new = r, values, [], set()
        # pieces of values with escaped delimiters in them: True where one has to be hidden,
        # False after what ends the value, None where only an older build can tell
        self.pieces = {}
        # what stands after a value and has to stay
        self.kept = []
        # what another file says without a key word
        self.bare = []

    def case(self, v, fold):
        return v if not fold or self.r.random() < 0.7 else self.r.choice([v.upper(), v.lower()])

    def said(self):
        """A text with values in it, each after a mark: what a string or a cell says."""
        r, out = self.r, []
        for _ in range(r.randint(1, 3)):
            n = len(self.marks)
            sep, end = r.choice(BEFORE), r.choice(AFTER)
            if r.random() < 0.3:
                v, key = new_value(r, n)
                if key:
                    sep, end = key, " "
                shown = v
                self.new.add(n)
            else:
                v, _, fold = r.choice(self.values)
                if v[0] == '"' and sep.endswith("\\"):
                    # `\"` is an escape where only some of an escape's own letters are escaped
                    sep = "="
                shown = self.case(v, fold)
                # upper and lower case of some letters is not one letter
                if shown.casefold() != v.casefold():
                    shown = v
            self.marks.append((v, sep, end))
            out.append(f"~{n}~{sep}{shown}{end}")
        if n not in self.new and r.random() < 0.3:
            # the value ends the string
            out[-1] = out[-1][: -len(end)]
            self.marks[-1] = (v, sep, "")
        return r.choice(["", "at C:\\new\\temp ", "x "]) + "".join(out)

    def fresh(self):
        """A line of a log with a new value written with escapes, in JSON or not."""
        r, n = self.r, len(self.marks)
        v, key = new_value(r, n)
        sep = key or r.choice(["", " ", "=", "(", "B:", "\n", "x:\n"])
        self.new.add(n)
        self.marks.append((v, sep, " "))
        text = f"~{n}~{spell(r, sep, 0)}{ordinary(r, v)} "
        for k in range(r.randrange(4)):
            text = f'{{"m": "{spell(r, text, 0) if k else text}"}}'
        if r.random() < 0.3:
            text = '1,"' + text.replace('"', '""') + '"'
        return text if '"' in text else f"msg={text}"

    def piece(self, must):
        p = f"q{len(self.pieces)}w{self.r.randrange(16**5):05x}"
        self.pieces[p] = must
        return p

    def cut(self, must=True):
        """The text of a JSON string: a password, login or URL with escaped delimiters in it.
        A delimiter as a private character is written later, as an escape of the outermost
        string (`outermost`)."""
        r = self.r
        key = r.choice(["password=", "login=", "token: ", "user=", "https://", "https://"])
        url = key == "https://"
        delimiters = "')]}" if url else ",;&'<>)]}{[|\""
        out = key + self.piece(must) + (".example.org/a" if url else "")
        if not url:
            first = next(reversed(self.pieces))
            self.pieces[first] = True
            self.bare.append(first)
        for _ in range(r.randint(1, 4)):
            c = r.choice(delimiters)
            if c == '"' and r.random() < 0.3:
                out += '\\"'
            elif c != '"' and r.random() < 0.2:
                out += chr(0xE000 + ord(c))
            else:
                out += escaped(r, c)
            if r.random() < 0.2:
                out += escaped(r, r.choice(delimiters))
            out += (r.choice(["", "/", "?lang=", ".", "/u?a=1&b="]) if url else r.choice(["", "", "k=", "$"])) + self.piece(must)
        end = r.choice([" ", " ", "\\u0020", "\\n", "\\t", escaped(r, r.choice(delimiters)) + " "] + ["\\u003c", "\\u0022", "\\u003E"] * url)
        return r.choice(["", "x ", "("]) + out + end + self.piece(False if end != " " else None) + r.choice(["", " y"])

    def cut_line(self):
        r = self.r
        text = self.cut()
        for k in range(r.randrange(4)):
            text = f'{{"m": "{spell(r, text, 0) if k else text}"}}'
        text = outermost(r, text)
        if r.random() < 0.3:
            text = '1,"' + text.replace('"', '""') + '"'
        return text if '"' in text else f"msg={text}"

    def doc(self, depth=0):
        r = self.r
        if depth < 3 and r.random() < 0.3:
            inner = self.doc(depth + 1)
        else:
            inner = self.said()
        dense = r.choice([0, 0, 0.1, 1])
        extra = r.choice(["", ', "e": ""', ', "p": "C:\\\\new\\\\temp"', ', "n": [1, 2.5, null]'])
        if r.random() < 0.15:
            extra += f', "c": "{outermost(r, self.cut(None))}"'
        if r.random() < 0.3:
            # the value is the whole string
            v = r.choice(self.values)[0]
            extra += f', "~{len(self.marks)}~": "{spell(r, v, dense)}"'
            self.marks.append((v, '": "', '"'))
        s = f'{{"id": {r.randrange(99)}, "m": "{spell(r, inner, dense)}"{extra}}}'
        return s if r.random() < 0.8 else f"[{s}, true]"

    def line(self):
        r = self.r
        k = r.randrange(12)
        if k > 9:
            return self.cut_line()
        if k == 9:
            # a log that escapes line ends and tabs, and nothing else
            return "raw=" + one_line(self.said())
        if k > 6:
            return self.fresh()
        if k == 6:
            # the doubled quotes are one of the four levels
            return f'{r.randrange(9)},"' + self.doc(1).replace('"', '""') + '"'
        if k < 3:
            return self.doc()
        if k == 3:
            return "12:00 INFO " + self.doc()
        if k == 4:
            return "msg=" + spell(r, self.said(), r.choice([0, 0.2]))
        return "x " + self.said().replace("\n", " ")

    def text(self):
        return "".join(self.line() + "\n" for _ in range(self.r.randint(1, 5)))

    def table(self, quoted=0):
        """Rows of a CSV file; `quoted` is 1 where the doubled quotes are one more spelling
        to read, since the file is not known to be CSV: four are read."""
        s = io.StringIO()
        w = csv.writer(s, quoting=self.r.choice([0, 1]))
        w.writerow(["n", "doc"])
        for i in range(self.r.randint(1, 4)):
            cell = self.doc(quoted) if self.r.random() < 0.6 else self.said()
            if quoted and any(v == 'Lobby 55"' for v, _, _ in self.values):
                # whether `55""` closes a string is read from its line (a stated limit)
                cell = cell.replace("\r\n", " ").replace("\n", " ")
            w.writerow([i, cell])
        return s.getvalue()

    def file(self, kind):
        r = self.r
        if kind in (".log", ".txt", ""):
            t = self.text() if r.random() < 0.7 else self.table(1)
            if r.random() < 0.2:
                return b"\xff\xfe" + t.encode("utf-16-le")
            return t.encode()
        if kind == ".doc.txt":
            return (json.dumps(json.loads(self.doc()), indent=2, ensure_ascii=r.random() < 0.5) + "\n").encode()
        if kind == ".json":
            return (self.doc() + "\n").encode()
        if kind == ".jsonl":
            return "".join(self.doc() + "\n" for _ in range(r.randint(1, 4))).encode()
        if kind == ".csv":
            return self.table().encode()
        if kind == ".log.gz":
            return gzip.compress(self.text().encode(), mtime=0)
        if kind == ".pcap":
            out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            for _ in range(r.randint(1, 3)):
                # only printable ASCII is shown of a payload
                n, bare = len(self.marks), len(self.bare)
                p = "".join(c if " " <= c < "\x7f" else "".join("\\u%04x" % u for u in units(c)) for c in self.doc()).encode()
                if len(p) > 4000:  # what is shown stops at 4096 characters
                    del self.marks[n:], self.bare[bare:]
                    self.new = {k for k in self.new if k < n}
                    p = b"{}"
                f = bytes([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0]) + struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(p), 1, 0, 64, 17, 0, b"\x7f\0\0\1", b"\x7f\0\0\1") + struct.pack(">HHHH", 4000, 4001, 8 + len(p), 0) + p
                out += struct.pack("<IIII", 0, 0, len(f), len(f)) + f
            return out
        if kind == ".db":
            p = f"{WORK}/t.db"
            if os.path.exists(p):
                os.remove(p)
            c = sqlite3.connect(p)
            c.execute("create table t (n integer, doc text)")
            c.executemany("insert into t values (?, ?)", [(i, self.doc() if r.random() < 0.6 else self.said()) for i in range(r.randint(1, 4))])
            c.commit()
            c.close()
            return open(p, "rb").read()
        if kind == ".xlsx":
            esc = lambda t: t.replace("&", "&amp;").replace("<", "&lt;").replace("\n", "&#10;").replace("\t", "&#9;")
            rows = "".join(f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t xml:space="preserve">{esc(self.doc())}</t></is></c></row>' for i in range(1, r.randint(2, 4)))
            rel, main = "http://schemas.openxmlformats.org/officeDocument/2006/relationships", "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
            pk = "http://schemas.openxmlformats.org/package/2006"
            s = io.BytesIO()
            with zipfile.ZipFile(s, "w") as z:
                z.writestr("[Content_Types].xml", f'<Types xmlns="{pk}/content-types"/>')
                z.writestr("_rels/.rels", f'<Relationships xmlns="{pk}/relationships"><Relationship Id="r1" Type="{rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
                z.writestr("xl/workbook.xml", f'<workbook xmlns="{main}" xmlns:r="{rel}"><sheets><sheet name="S" sheetId="1" r:id="r1"/></sheets></workbook>')
                z.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{pk}/relationships"><Relationship Id="r1" Type="{rel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
                z.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{main}"><sheetData>{rows}</sheetData></worksheet>')
            return s.getvalue()
        members = [(f"m{i}{k}", self.file(k)) for i, k in enumerate(r.choices([".log", ".json", ".csv", ".jsonl", ".txt"], k=r.randint(1, 3)))]
        s = io.BytesIO()
        if kind == ".zip":
            with zipfile.ZipFile(s, "w") as z:
                for n, b in members:
                    z.writestr(n, b)
        else:
            with tarfile.open(fileobj=s, mode="w") as t:
                for n, b in members:
                    i = tarfile.TarInfo(n)
                    i.size = len(b)
                    t.addfile(i, io.BytesIO(b))
        return s.getvalue()


class Quoted(Tree):
    """Files with new values, most of them only in escaped or doubled quotes (R37)."""

    def __init__(self, r):
        super().__init__(r, [])
        # values to write without a key word
        self.said_plainly = []
        self.least, self.most = 0, 4
        # how many levels of quotes a value may have in it
        self.inside = 0

    def keep(self):
        self.kept.append(f"k{len(self.kept)}e{self.r.randrange(16**5):05x}")
        return self.kept[-1]

    def value(self, quotes=True):
        """A value of one or more pieces, each of which has to be hidden."""
        r = self.r
        if r.random() < 0.4:
            v = self.piece(True)
        else:
            between = [" ", ",", ";", "&", ")", "]", "}", "{", "|", "'", "\\", ", ", "\u00e9", "/", ": ", "="] + ['"', '"', "\n"] * quotes
            v = "".join(self.piece(True) + r.choice(between) for _ in range(r.randint(1, 3)))
            v = r.choice(["", "", "$", " ", "(", '"' if quotes else "!"]) + v + r.choice(["", self.piece(True)])
        if r.random() < 0.3:
            self.said_plainly.append(v)
        return v

    def fields(self, numbers, keys=("password", "user", "username", "login")):
        """One key and its value. A number becomes a token without quotes, as in a text written
        plainly, so a document that is in no string would not be JSON any more."""
        r = self.r
        key = r.choice(keys)
        k = r.randrange(10)
        if k < 6:
            v = self.value()
        elif k == 6:
            v = [self.value() for _ in range(r.randint(1, 3))] + r.choice([[], [5], [True, None]])
        elif k == 7 and numbers:
            v = int("7" + "".join(r.choice("123456789") for _ in range(9)))
            self.pieces[str(v)] = True
        else:
            v = r.choice(["", "none", "NULL", True, None, False, "***", "<LOGIN_9999>"])
        return {key: v}

    def nested(self, least, most):
        """A document in `least` to `most` strings of others, as text."""
        r = self.r
        levels = r.randint(least, most)
        write = lambda x: json.dumps(x, ensure_ascii=r.random() < 0.5, separators=r.choice([(",", ":"), (", ", ": "), (",", ": ")]))
        if levels and r.random() < 0.35:
            # not a document inside, but text with a value in quotes
            v = self.value(False)
            text = f'{r.choice(["", "x "])}{r.choice(["password=", "login: ", "token = ", "user="])}"{v}" {self.keep()}'
        else:
            text = write({"n": r.randrange(99), **self.fields(levels > 0), "after": self.keep(), **(self.fields(levels > 0, ("token", "api_key", "db_password", "Secret")) if r.random() < 0.5 else {}), "z": self.keep()})
        for _ in range(levels):
            text = r.choice([
                lambda: write({"m": text}),
                lambda: write({"log": text + "\n", "stream": "stdout"}),
                lambda: write({"a": [1, text], "b": self.keep()}),
            ])()
        return text

    def doc(self, depth=0):
        return self.nested(self.least, self.most - depth)

    def said(self):
        return self.nested(1, 2)

    def line(self):
        r = self.r
        k = r.randrange(8)
        if k == 0 and self.said_plainly:
            v = r.choice(self.said_plainly)
            if "\n" not in v:
                return f"seen ({v}) {self.keep()}"
        if k == 1:
            return f"INFO body={json.dumps(self.nested(0, 2))} {self.keep()}"
        if k == 2:
            return f'{r.randrange(9)},"' + self.nested(0, 2).replace('"', '""') + f'",{self.keep()}'
        if k == 3:
            return "12:00 INFO " + self.doc()
        return self.doc()

    def file(self, kind):
        # a list laid out over lines is read only field by field (a stated limit)
        self.least = 1 if kind == ".doc.txt" else 0
        self.most = (2 if kind in (".pcap", ".db", ".xlsx") else 3 if kind in (".zip", ".tar") else 4) - self.inside
        return super().file(kind)


class Alone(Quoted):
    """Files with values that are left alone and hold a find of their own (R37)."""

    def __init__(self, r):
        super().__init__(r)
        self.allowed, self.inside = [], 1

    def piece(self, must):
        p = f"h{len(self.pieces)}w{self.r.randrange(16**5):05x}"
        self.pieces[p] = must
        return p

    def find(self, must=True):
        """A key word and its value, as a text in a value says it."""
        r = self.r
        key = r.choice(["password", "login", "token", "user", "username", "secret", "pwd"])
        sep = r.choice(["=", "=", ": ", " = "])
        p = self.piece(must)
        return key + sep + r.choice([p, p, f'"{p}"', f"'{p}'", f'"{p} {self.piece(must)}"', f"'{p}, {self.piece(must)}'"])

    def value(self, quotes=True):
        r = self.r
        k = r.randrange(10)
        if k == 0:
            return super().value(quotes)
        day = f"2026-{r.randint(1, 12):02}-{r.randint(1, 28):02}"
        time = f"{r.randrange(24):02}:{r.randrange(60):02}:{r.randrange(60):02}"
        start = r.choice([day, f"{day} {time}", f"{day}T{time}Z", f"{day} {time}.{r.randrange(999)}"])
        if k < 3:
            # not left alone; without quotes, since a piece with one of a pair would be a value
            # itself, wherever else it stands
            start = r.choice(["none", "NULL", "***", "--", time, "off", "<LOGIN_9999>"])
            return f"{start} {r.choice(['password', 'token', 'login'])}={self.piece(True)}"
        text = lambda: start + r.choice([" ", " ", ", ", "; ", "/", " (", " x "]) + r.choice([" ", " and ", ", "]).join(self.find() for _ in range(r.randint(1, 2))) + r.choice(["", " ok", " ", "\\"] + ["\n"] * quotes)
        v = text()
        while not quotes and ('"' in v or v.endswith("\\")):
            v = text()
        if k > 7:
            # once the find in it is hidden, the copy holds a value the list does not name, so
            # the rest is hidden too, in pieces that are values themselves: plain ones here
            v = f"note{len(self.allowed)} {r.choice(['password', 'token', 'login', 'user'])}={self.piece(True)} seen"
            self.allowed.append(v)
        return v

    def mess(self):
        """A line nobody writes: cut off, or with quotes that do not match."""
        r = self.r
        day = r.choice(["2026-12-22", "2026-12-22 10:00:00"])
        parts = [r.choice(["user=", '"login":', "password=", "token: ", '"secret": [', "'pwd':", "\\nuser=", "\\tlogin: ", '\\n"username":', "\\nhttp://a/", "\\nBearer ", '"Authorization": "Basic ', "authorization:'basic "]) + r.choice(["", '"', "'", "[", '\\"']) + r.choice(["", day, "none", "***", day + " "]) + r.choice(["", " ", '"', "'", ",", "]"]) + r.choice(["", self.find(None), self.piece(None)]) for _ in range(r.randint(2, 5))]
        if r.random() < 0.3:
            # a value known whole, and written where only a part of it would be found
            v = self.piece(None) + r.choice([" ", ",", "-", "; "]) + self.piece(None)
            parts = [r.choice([f'login="{v}"', f"token='{v}'"]), "\n", r.choice(["x\\nlogin=", "\\tuser: ", '"Authorization":"Basic ', "x\\nhttp://a/", "\\nBearer "]) + v + " y", *parts]
        t = r.choice([" ", ",", ""]).join(parts)
        for _ in range(r.randrange(3)):
            t = r.choice([lambda: json.dumps({"m": t}), lambda: '1,"' + t.replace('"', '""') + '"'])()
        return t[: r.randint(len(t) // 2, len(t))] if r.random() < 0.3 else t

    def line(self):
        r = self.r
        if r.randrange(8) == 0:
            return f"{r.choice(['user', 'token'])}=2026-12-22{r.choice(['/', '|', ';', '+'])}{self.find()} {self.keep()}"
        return super().line()


class Late(Quoted):
    """Files with the two forms of R38."""

    def piece(self, must):
        p = f"n{len(self.pieces)}w{self.r.randrange(16**5):05x}"
        self.pieces[p] = must
        return p

    def cased(self, w):
        return self.r.choice([w, w, w.upper(), w.capitalize(), "".join(self.r.choice([c, c.upper()]) for c in w)])

    def message(self):
        """What a program says in several lines, or in columns: a login key begins some."""
        r, out = self.r, self.r.choice(["", "hello", "at C:\\new\\temp", "ok."])
        for _ in range(r.randint(1, 4)):
            blank = r.choice(["\n", "\n", "\t", "\r\n", "\r", "\n\t", "\b", "\f", "\v", "\x01", "\u00a0", "\u2028"])
            key = self.cased(r.choice(["login", "user", "username"]))
            v = self.piece(True)
            if r.random() < 0.2:
                v = f'"{v} {self.piece(True)}"'
            # where nothing shows JSON a value without quotes ends at a blank written as itself
            out += blank + key + r.choice(["=", "=", ": ", " = ", ":"]) + v + r.choice([" ", "\n ", "\t ", ", "]) + self.keep()
        return out

    def header(self):
        r = self.r
        name = self.cased(r.choice(["authorization", "authorization", "proxy-authorization"]))
        run = r.choice(["", "/", "+"]).join(self.piece(True) for _ in range(r.randint(1, 3)))
        return {name: self.cased("basic") + " " * r.randint(1, 2) + run + "=" * r.randrange(3)}

    def nested(self, least, most):
        r = self.r
        levels = r.randint(least, most)
        write = lambda x: json.dumps(x, ensure_ascii=r.random() < 0.5, separators=r.choice([(",", ":"), (", ", ": ")]))
        k = r.randrange(3)
        d = {"n": 5, **(self.header() if k else {}), "a": self.keep()}
        # a message is the text of a string already, so it is one level itself
        if k < 2 and levels:
            d["log"], levels = self.message(), levels - 1
        text = write(d)
        for _ in range(levels):
            text = write(r.choice([lambda: {"m": text}, lambda: {"log": text + "\n", "stream": "stdout"}, lambda: {"a": [1, text], "b": self.keep()}])())
            if r.random() < 0.15:
                text = text.replace("/", "\\/")
        return text

    def line(self):
        r = self.r
        if r.randrange(5) == 0:
            # nothing shows JSON: what follows a value up to a blank is hidden with it
            return f"raw=x{r.choice(['\\n', '\\t', '\\r', '\\\\n', '\\b', '\\f'])}{r.choice(['login', 'user'])}={self.piece(True)} {self.keep()}"
        return super().line()


class Tail(Quoted):
    """Files with values that have escaped text after them (R39)."""

    def piece(self, must):
        p = f"t{len(self.pieces)}w{self.r.randrange(16**5):05x}"
        self.pieces[p] = must
        return p

    def word(self, upper):
        """A word that no other file holds."""
        w = "".join(self.r.choice("bcdfghjklmpqvwxz") for _ in range(9))
        return w.upper() if upper else w

    def tailed(self):
        """A key word, a value and an escape with text after it, as the text of a string."""
        r = self.r
        login = r.random() < 0.5
        key = r.choice(["login", "user", "username"] if login else ["password", "token", "secret", "api_key", "pwd"])
        end = r.choice(["\\n", "\\n", "\\t", "\\r\\n", "\\r", "\\f", "\\b", "\\u000a", "\\u000A", "\\u0009", "\\u0020", "\\u00a0"] + [escaped(r, c) for c in ",;&'<>)]}{[|"])
        k = r.randrange(6)
        self.either = k == 0
        if self.either:
            # nothing tells which it is: the whole is hidden, and the first part may be a domain
            v, first = r.choice(["\\n", "\\t", "\\r", "\\b", "\\f"]), self.word(r.random() < 0.7)
            whole = first + v + self.piece(True)
            self.kept.append(first)
            self.bare.append(first)
            if r.random() < 0.5:
                # known as it is written: with more backslashes where a string doubles them
                return f"{key}={whole}"
            self.bare.append(whole)
            return f"{key}={whole}{end}reason=x"
        if k == 1:
            # a word, but the text after it shows the escape
            v = self.word(r.random() < 0.3)
            self.pieces[v] = True
            tail = r.choice(["reason=x", "page=2&x=1", "k = v"])
        else:
            v = r.choice([self.piece(True), self.piece(True) + r.choice([".", "-", "_", "$", "\\q"]) + self.piece(True)])
            tail = r.choice(["reason=x", "retry later", "", "- next", "page=2", "ip=10.1.2.3 x", "password: ", "C:\\new", "ok" + end + "z=1"])
        self.bare.append(v)
        return f"{key}{r.choice(['=', '=', ': '])}{v}{end}{tail}"

    def line(self, table=True):
        r = self.r
        text = r.choice(["", "x ", "login failed\\n", "GET /in?", "at C:\\new\\temp "]) + self.tailed()
        for k in range(r.randrange(5)):
            if k == 0 and not self.either and r.random() < 0.7:
                # in a JSON string, which shows that its own escapes are escapes
                text = re.sub(r"\\(?![nrtbfu])", r"\\\\", text)
                text = f'{{"m": "{text}"}}'
            else:
                text = f'{{"m": {json.dumps(text)}}}'
        if table and r.random() < 0.2:
            text = '1,"' + text.replace('"', '""') + '"'
        return text if '"' in text else r.choice(["raw={}", 'msg="{}"', "{}"]).format(text)

    def doc(self, depth=0):
        r = self.r
        # no table in it: its value would hold a backslash beside another (a stated limit)
        return json.dumps({"n": 1, "m": self.line(False) if depth < 3 else self.tailed(), "a": self.keep()})

    def said(self):
        return self.line()

    def table(self, quoted=0):
        s = io.StringIO()
        w = csv.writer(s)
        w.writerow(["n", "doc"])
        for i in range(self.r.randint(1, 4)):
            w.writerow([i, self.line()])
        return s.getvalue()


class Sentence(Tail):
    """Files with values that a sign ends the sentence after (R40)."""

    def piece(self, must):
        p = f"s{len(self.pieces)}w{self.r.randrange(16**5):05x}"
        self.pieces[p] = must
        return p

    def tailed(self):
        r = self.r
        key = r.choice(["login", "user", "username", "password", "token", "secret", "api_key", "pwd"])
        sign = r.choice([".", ".", ":", ":", "!", "?", "...", "?!", ".:", "\u2026", "\u3002"])
        after = r.choice([" ", " retry later", "", ", next", "; next", " " + key + " again", "\\n", "\\nreason=x", "\\tretry", "\\r\\nretry", "\\u0026page=2", "\\u0020x"])
        self.either = after == "\\tretry" and r.random() < 0.5
        if self.either:
            # what stands before the escape may be a word: it is learned with its sign at most
            v = self.word(False)
            self.kept.append(v)
        else:
            v = r.choice([self.piece(True), self.piece(True) + r.choice([".", "-", "_", "$"]) + self.piece(True)])
        self.bare.append(v)
        return f"{key}{r.choice(['=', '=', ': '])}{v}{sign}{after}"


KINDS = [".log", ".log", ".txt", "", ".doc.txt", ".json", ".jsonl", ".csv", ".log.gz", ".pcap", ".db", ".xlsx", ".zip", ".tar"]


def contents(name, b):
    """The texts in a file, with the archives opened: (name, text)."""
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            for n in z.namelist():
                yield from contents(f"{name}!{n}", z.read(n))
    elif name.endswith(".tar"):
        with tarfile.open(fileobj=io.BytesIO(b)) as t:
            for m in t:
                yield from contents(f"{name}!{m.name}", t.extractfile(m).read())
    elif name.endswith(".gz"):
        yield from contents(name[:-3], gzip.decompress(b))
    elif name.endswith((".pcap", ".db", ".xlsx")):
        return  # their text is in the derivative
    elif b[:2] == b"\xff\xfe":
        yield name, b[2:].decode("utf-16-le")
    else:
        yield name, b.decode()


SIMPLE = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def unescape(t):
    def one(m):
        s = m.group(0)
        if len(s) == 2:
            return SIMPLE.get(s[1], s[1])
        return struct.pack(f">{len(s) // 6}H", *(int(s[i + 2 : i + 6], 16) for i in range(0, len(s), 6))).decode("utf-16-be", "replace")

    return re.sub(r'\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\["\\/bfnrt]', one, t)


def readings(t):
    seen, todo = {t}, [(t, 0)]
    while todo:
        t, d = todo.pop()
        yield t
        if d < 4:
            for u in (unescape(t), t.replace('""', '"')):
                if u not in seen:
                    seen.add(u)
                    todo.append((u, d + 1))


def blank(t):
    """t with each run of white space as one space: a line ending may be written anew."""
    return re.sub(r"\s+", " ", t)


def goes_on(got, want, sep):
    """A URL or login that was hidden together with an escape and what comes after it."""
    past = "\\" in got or got[len(want) : len(want) + 1] in tuple("')]}")
    return ("://" in want or "login" in sep) and past and any(x.lower().startswith(want.lower()) for x in readings(got))


def docs(name, text):
    """Every JSON document a text holds, as this file's own reader finds them."""
    base = name.rsplit("!", 1)[-1]
    if base.endswith((".json", ".doc.txt")):
        try:
            return [json.loads(text)]
        except ValueError:
            return [None]
    if base.endswith((".csv", ".db.txt", ".xlsx.csv")):
        cells = [c for row in csv.reader(io.StringIO(text, newline="")) for c in row]
    else:
        cells = text.split("\n")
    out = []
    for c in cells:
        if c.startswith("INFO body="):
            try:
                out.append(json.loads(c[c.index('"') : c.rindex('"') + 1]))
            except ValueError:
                out.append(None)
            continue
        for start in ("{", "["):
            if c.startswith(start) or start in c and c.startswith("12:00 INFO "):
                try:
                    out.append(json.loads(c[c.index(start) :]))
                    break
                except ValueError:
                    pass
        else:
            out.append(None)
    return out


def flat(x):
    """A document with the documents in its strings read too."""
    if isinstance(x, dict):
        return {k: flat(v) for k, v in x.items()}
    if isinstance(x, list):
        return [flat(v) for v in x]
    if isinstance(x, str) and x[:1] in "{[":
        try:
            return flat(json.loads(x))
        except ValueError:
            return x.casefold()
    return x.casefold() if isinstance(x, str) else x


def tree(d):
    for p, _, fs in os.walk(d):
        for f in sorted(fs):
            yield os.path.relpath(f"{p}/{f}", d), open(f"{p}/{f}", "rb").read()


def readable(pieces, out):
    """Which of the pieces can be read in the texts of a copy."""
    found = set()
    for name, b in tree(out):
        for _, text in contents(name, b):
            if any(p in text for p in pieces) or "\\" in text:
                found |= {p for x in readings(text) for p in pieces if p in x}
    return found


def left(p):
    """All a strip left: exit code, messages and files, without the time of the run."""
    got = {"exit": str(p.returncode).encode(), "stdout": p.stdout.encode(), "stderr": p.stderr.encode()}
    for d in "out", "z", "v":
        got |= {f"{d}/{n}": b for n, b in tree(f"{WORK}/{d}")}
    # the notice names the run, so its hash in the manifest is this run's own
    own = hashlib.sha256(got.get("out/_WITHHELD.txt", b"")).hexdigest().encode()
    # a second run within a second has `-2` after its time
    when = rb"20\d\d-\d\d-\d\dT\d\d:?\d\d:?\d\d(\+00:00|Z0000)(-\d+)?"
    for i, n in enumerate(sorted({n.split("/")[2] for n in got if n.startswith("v/runs/")})):
        got = {k.replace(f"v/runs/{n}/", f"v/runs/{i}/"): b for k, b in got.items()}
    return {re.sub(when, b"TIME", n.encode()): re.sub(when, b"TIME", b).replace(own, b"NOTICE") for n, b in got.items()}


def messes(prog, older, r, count):
    """Lines that nobody writes, by themselves, since what a detector takes for a value there
    is odd and may be hidden all over a tree. Which pieces can be read that the older build
    hides in a copy it does write. Not in a CSV file: a value in quotes with a comma in it is
    two cells there, and a value before it that covers its key word leaves the second."""
    a = Alone(r)
    bad = set()
    for i in range(3):
        d = f"{WORK}/m{i}"
        os.makedirs(d)
        n = len(a.pieces)
        open(f"{d}/a{r.choice(['.log', '.jsonl', '.txt', ''])}", "w").write("".join("x " * r.randrange(2) + a.mess() + "\n" for _ in range(r.randint(1, 3))))
        pieces, left = list(a.pieces)[n:], []
        for name, build in ("new", prog), ("old", older):
            p = subprocess.run([build, "strip", d, d + name, "--pii-dir", d + name + "z", "--no-progress"], capture_output=True)
            count[f"messes, {name} {p.returncode}"] += 1
            left.append(readable(pieces, d + name) if p.returncode == 0 else None)
        count["messes, pieces"] += len(pieces)
        if None not in left:
            bad |= left[0] - left[1]
            count["messes, pieces only the older build leaves"] += len(left[1] - left[0])
    return bad


def seed_run(prog, seed, count, older, jobs):
    r = random.Random(seed)
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK + "/src")
    values = r.sample(POOL, r.randint(3, 7))
    t = Tree(r, values)
    # the files of R37, by generators of their own so that a seed keeps its other files
    written = {}
    for name, q in ("q", Quoted(random.Random(f"quoted {seed}"))), ("h", h := Alone(random.Random(f"alone {seed}"))), ("n", Late(random.Random(f"late {seed}"))), ("t", Tail(random.Random(f"tail {seed}"))), ("s", Sentence(random.Random(f"sentence {seed}"))):
        for i in range(q.r.randint(1, 3)):
            k = q.r.choice(KINDS)
            written[f"{name}{i}{k}"] = q.file(k)
        t.pieces |= q.pieces
        t.kept += q.kept
        t.bare += q.bare
        count[{"q": "values in escaped quotes, pieces", "h": "in values left alone, pieces", "n": "in the forms of R38, pieces", "t": "with escaped text after them, pieces", "s": "with a sentence sign after them, pieces"}[name]] += sum(m is True for m in q.pieces.values())
    quote = lambda v: json.dumps(v, ensure_ascii=False)
    deny = [v for v, how, _ in values if how is None and r.random() < 0.6]
    ents = [v for v, how, _ in values if how is None and v not in deny]
    # an identifier list has separators of its own: such a value goes on the denylist
    deny += [v for v in ents if ";" in v]
    ents = [v for v in ents if ";" not in v]
    open(WORK + "/c.toml", "w").write(f"denylist = [{', '.join(map(quote, deny))}]\nallowlist = [{', '.join(map(quote, h.allowed))}]\n")
    with open(WORK + "/e.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "label", "identifiers"])
        w.writerows([i + 1, f"SITE{i}", v] for i, v in enumerate(ents))
    opts = ["--no-progress", "--config", WORK + "/c.toml", "--entities", WORK + "/e.csv"]
    run = lambda *a: subprocess.run([prog, *a], capture_output=True, text=True)
    teach = "".join(how.format(v) + "\n" for v, how, _ in values if how)
    vault = r.random() < 0.4
    if vault:
        opts += ["--project", WORK + "/v"]
    if vault and r.random() < 0.5:
        # an earlier run taught them
        os.makedirs(WORK + "/src0")
        open(WORK + "/src0/t.log", "w").write(teach)
        p = run("strip", WORK + "/src0", WORK + "/out0", "--pii-dir", WORK + "/z0", *opts)
        assert p.returncode == 0, p.stderr
    else:
        open(f"{WORK}/src/{r.choice(['0', 'm', 'zz'])}-teach.log", "w").write(teach)
    for i in range(r.randint(1, 5)):
        k = r.choice(KINDS)
        n = f"f{i}{k}"
        if r.random() < 0.15:
            v = r.choice(values)[0]
            n = "n " + spell(r, v, r.choice([0, 0.3])).replace("/", "_") + f" {i}{k}"
        if len(n.encode()) < 200:
            open(f"{WORK}/src/{n}", "wb").write(t.file(k))
    for n, b in written.items():
        open(f"{WORK}/src/{n}", "wb").write(b)
    # the same values by themselves, in a file read before the others or after them
    b = random.Random(f"bare {seed}")
    b.shuffle(t.bare)
    said = [f"later {v} {b.choice(['came back', 'rang', 'was tried'])}" for v in t.bare]
    name = b.choice(["0", "zz"]) + "-bare" + b.choice([".txt", ".log", ".json", ".csv"])
    with open(f"{WORK}/src/{name}", "w", newline="") as f:
        if name.endswith(".json"):
            json.dump(said, f)
        elif name.endswith(".csv"):
            csv.writer(f).writerows([["n", "doc"], *enumerate(said)])
        else:
            f.write("".join(x + "\n" for x in said))
    count["values by themselves"] += len(said)
    zone = ["--pii-dir", WORK + "/z"]
    scan = None if vault else run("scan", WORK + "/src", "--pii-dir", WORK + "/zs", *opts)
    strip = lambda *a: run("strip", WORK + "/src", WORK + "/out", *zone, *opts, *a)
    bad = []
    if jobs:
        # one worker first, at the same paths, with the vault as it is now
        if os.path.isdir(WORK + "/v"):
            shutil.copytree(WORK + "/v", WORK + "/v0")
        one = left(strip())
        for d in "out", "z", "v":
            shutil.rmtree(f"{WORK}/{d}", ignore_errors=True)
        if os.path.isdir(WORK + "/v0"):
            os.rename(WORK + "/v0", WORK + "/v")
        p = strip("--jobs", jobs)
        many = left(p)
        differ = sorted(n for n in one.keys() | many.keys() if one.get(n) != many.get(n))
        if differ:
            bad.append(f"one worker leaves another {differ[:5]}")
        count["compared with one worker"] += 1
    else:
        p = strip()
    count[f"strip {p.returncode}"] += 1
    if p.returncode:
        return bad + [f"strip exit {p.returncode}: {p.stderr[-300:]} {p.stdout[-600:]}"]
    if scan and json.loads(scan.stdout)["would_replace"] != json.loads(p.stdout)["replacements"]:
        bad.append("scan and strip count differently")
    m = WORK + ("/v/map.json" if vault else "/z/decode.json")
    v = run("verify", WORK + "/out", "--map", m, "--no-progress")
    if v.returncode:
        bad.append(f"verify exit {v.returncode}: {v.stdout[-400:]}")
    entries = json.load(open(m))
    entries = entries.get("entries", entries)
    fold = {v: f for v, _, f in values}
    word = {}
    for v, _, f in values:
        edge = r"[A-Za-z0-9]"
        word[v] = re.compile(f"(?<!{edge}){re.escape(v)}(?!{edge})", re.I if f else 0)
    for k in t.new:
        word[t.marks[k][0]] = re.compile(re.escape(t.marks[k][0]), re.I)
    seen, letters, longer, was = set(), set(), set(), {}
    for name, b in tree(WORK + "/src"):
        for n, text in contents(name, b):
            was[n] = text
    for name, b in tree(WORK + "/out"):
        for v in word:
            if any(word[v].search(x) for x in readings(name)):
                bad.append(f"{v!r} in the name {name!r}")
        for n, text in contents(name, b):
            for x in readings(text):
                for v in word:
                    if h := word[v].search(x):
                        bad.append(f"{v!r} in {n!r}: {x[max(0, h.start() - 30):h.end() + 9]!r}")
                x = blank(x)
                for h in re.finditer(r"~(\d+)~", x):
                    k = int(h.group(1))
                    want, sep, end = t.marks[k]
                    rest = x[h.end() :]
                    ways = [(blank(sep), blank(end)), (one_line(sep), one_line(end))]
                    g = next(filter(None, (re.match(re.escape(a) + "(<[A-Z0-9_.]+>)" + re.escape(z), rest) for a, z in ways)), None)
                    if g:
                        seen.add(k)
                        got = entries[g.group(1)]["original"]
                        if got != want and goes_on(got, want, sep):
                            longer.add(k)
                        elif got != want and not (fold.get(want) and got.casefold() == want.casefold()):
                            bad.append(f"mark {k} in {n!r} has {g.group(1)} = {got!r}, not {want!r}")
                    elif (g := re.match("(?:%s)(<[A-Z0-9_.]+>)" % "|".join(re.escape(a) for a, _ in ways), rest)) and goes_on(entries[g.group(1)]["original"], want, sep):
                        # nothing shows JSON, so a URL or a login goes on past an escape
                        longer.add(k)
                    elif k in t.new and (g := re.match(r"[^<~]{0,14}\\(<[A-Z0-9_.]+>)", rest)):
                        # nothing shows JSON, so a detector took the letter of `\n` for the
                        # value's first: hidden, under a token of its own
                        if entries[g.group(1)]["original"] in ["n" + want, "t" + want]:
                            letters.add(k)
    shown = readable(t.pieces, WORK + "/out")
    if must := [p for p in shown if t.pieces[p]]:
        bad.append(f"pieces left in clear: {must[:5]}")
    if lost := set(t.kept) - readable(t.kept, WORK + "/out"):
        bad.append(f"hidden, though it follows a closing quote: {sorted(lost)[:5]}")
    if older:
        o = run("strip", WORK + "/src", WORK + "/out1", "--pii-dir", WORK + "/z1", *opts)
        unsure = {p for p in shown if t.pieces[p] is None}
        if o.returncode == 0 and (lost := unsure - readable(unsure, WORK + "/out1")):
            bad.append(f"the older build hides {sorted(lost)[:5]}")
        count[f"older strip {o.returncode}"] += 1
        if lost := messes(prog, older, random.Random(f"mess {seed}"), count):
            bad.append(f"the older build hides {sorted(lost)[:5]} of a mess")
    count["pieces"] += len(t.pieces)
    count["pieces that have to be hidden"] += sum(m is True for m in t.pieces.values())
    count["values"] += len(t.marks)
    count["new values"] += len(t.new)
    count["new values with a letter taken"] += len(letters - seen)
    count["values hidden with what follows"] += len(longer - seen)
    missing = set(range(len(t.marks))) - seen - letters - longer
    # a URL and a login end only at white space, say, so the detector takes the text after
    # an escaped line break or space with it, marks included: hidden, but nothing to check a
    # mark by
    taken = {k for k in missing if any("://" in m[0] or "login" in m[1] for m in t.marks[max(0, k - 2) : k])}
    count["marks taken by a URL or a login"] += len(taken)
    if missing := missing - taken:
        bad.append(f"no token beside marks {sorted(missing)[:5]}: {[t.marks[k] for k in sorted(missing)[:5]]}")
    b = run("reverse", WORK + "/out", WORK + "/back", "--map", m)
    count[f"reverse {b.returncode}"] += 1
    if b.returncode not in (0, 12):
        bad.append(f"reverse exit {b.returncode}")
    back = {n: x for name, c in tree(WORK + "/back") for n, x in contents(name, c)}
    out = {n: x for name, c in tree(WORK + "/out") for n, x in contents(name, c)}
    for n, text in was.items():
        if n not in out:
            continue
        if text.startswith(("n,doc", '"n","doc"')):
            shape = [[len(row) for row in csv.reader(io.StringIO(x, newline=""))] for x in (text, out[n])]
            if shape[0] != shape[1]:
                bad.append(f"{n!r} has other rows or cells after strip")
        a, o = docs(n, text), docs(n, out[n])
        c = docs(n, back[n]) if n in back else a
        count["documents"] += sum(x is not None for x in a)
        if [x is None for x in a] != [x is None for x in o]:
            bad.append(f"{n!r} is no longer JSON after strip")
        elif [x is None for x in a] != [x is None for x in c]:
            bad.append(f"{n!r} is no longer JSON after reverse")
        elif flat(a) != flat(c):
            d = next((x, y) for x, y in zip(a, c) if flat(x) != flat(y))
            bad.append(f"{n!r} reads otherwise after reverse: {d}")
        count["byte for byte"] += n in back and back[n] == text
        count["texts"] += 1
    return bad


def main():
    a = [x for x in sys.argv[1:] if x != "--keep"]
    given = {"--older": None, "--jobs": None}
    for name in given:
        if name in a:
            k = a.index(name)
            given[name] = a[k + 1]
            del a[k : k + 2]
    prog, n, first = a[0], int(a[1]), int(a[2]) if len(a) > 2 else 0
    count, bad = Counter(), 0
    for seed in range(first, first + n):
        found = seed_run(prog, seed, count, *given.values())
        if found:
            bad += 1
            if bad <= 12:
                print(f"seed {seed}:", *found[:4], sep="\n    ")
            if "--keep" in sys.argv:
                break
    if "--keep" not in sys.argv:
        shutil.rmtree(WORK, ignore_errors=True)
    print(f"{n} trees from seed {first}: {bad} bad;", ", ".join(f"{k} {v}" for k, v in sorted(count.items())))
    sys.exit(1 if bad else 0)


main()
