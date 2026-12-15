"""Scan JSON and JSONL files for values that silently lose data or
break stricter parsers.

json-traps does not use Python's ``json`` module to read the file. That
module is part of the problem: it happily accepts NaN, Infinity and
duplicate keys, and by the time it hands you a dict the evidence is
gone. Instead this module tokenizes the raw text itself, tolerantly,
so a file full of JSONC habits still gets fully scanned instead of
dying on the first comment.
"""

import argparse
import json
import os
import sys
import unicodedata
from typing import List, NamedTuple, Optional

# Largest integer JavaScript can represent exactly: 2**53 - 1.
JS_MAX_SAFE_INTEGER = 9007199254740991

DEFAULT_MAX_DEPTH = 100

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
JSON_SUFFIXES = (".json", ".jsonl", ".ndjson")
JSONL_SUFFIXES = (".jsonl", ".ndjson")

# Finding codes, for --ignore. Keep this list in sync with the README.
CODES = (
    "bom", "utf16", "invalid-utf8", "empty-file",
    "duplicate-key", "duplicate-key-normalized", "duplicate-key-case",
    "duplicate-key-whitespace",
    "unsafe-integer", "float-overflow", "float-underflow",
    "non-json-literal", "bare-word", "single-quoted-string",
    "comment", "trailing-comma",
    "lone-surrogate", "invalid-escape", "control-character",
    "unterminated-string", "unterminated-comment",
    "leading-zero", "plus-sign", "bare-decimal", "trailing-decimal",
    "hex-number", "number-separator",
    "deep-nesting", "unbalanced-bracket",
)


class Finding(NamedTuple):
    path: str
    line: int
    severity: str  # "error" or "warning"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (
            self.path, self.line, self.severity, self.code, self.message)


class _Token(NamedTuple):
    kind: str  # "{", "}", "[", "]", ":", ",", "string", "number", "word"
    value: object  # decoded string for strings, raw text otherwise
    line: int


_SIMPLE_ESCAPES = {
    '"': '"', "\\": "\\", "/": "/", "b": "\b",
    "f": "\f", "n": "\n", "r": "\r", "t": "\t",
}
_HEX = set("0123456789abcdefABCDEF")


class _Scanner:
    """Tolerant tokenizer. Collects findings as it goes and never
    raises on bad input; the worst case is a finding and moving on."""

    def __init__(self, text, path):
        self.text = text
        self.path = path
        self.pos = 0
        self.line = 1
        self.tokens = []
        self.findings = []

    def error(self, code, message, line=None):
        self.findings.append(Finding(
            self.path, self.line if line is None else line,
            "error", code, message))

    def warning(self, code, message, line=None):
        self.findings.append(Finding(
            self.path, self.line if line is None else line,
            "warning", code, message))

    def peek(self, offset=0):
        i = self.pos + offset
        return self.text[i] if i < len(self.text) else ""

    def advance(self, count=1):
        chunk = self.text[self.pos:self.pos + count]
        self.line += chunk.count("\n")
        self.pos += count
        return chunk

    def run(self):
        while self.pos < len(self.text):
            ch = self.peek()
            if ch in " \t\r\n":
                self.advance()
            elif ch == "\ufeff":
                self.error("bom", "byte order mark (U+FEFF) in the file; "
                                   "JSON.parse and strict parsers reject it")
                self.advance()
            elif ch in "{}[]:,":
                self.tokens.append(_Token(ch, ch, self.line))
                self.advance()
            elif ch == '"':
                self._string()
            elif ch == "'":
                self._single_quoted()
            elif ch == "/" and self.peek(1) in "/*":
                self._comment()
            elif ch.isdigit() or (
                    ch in "+-" and (self.peek(1).isdigit()
                                    or self.peek(1) == ".")) or (
                    ch == "." and self.peek(1).isdigit()):
                self._number()
            elif ch == "-" and self.text.startswith("Infinity", self.pos + 1):
                self.error("non-json-literal",
                           "-Infinity is not valid JSON; Python's json "
                           "accepts it, JSON.parse and strict parsers "
                           "reject it")
                self.tokens.append(_Token("number", "-Infinity", self.line))
                self.advance(len("-Infinity"))
            elif ch.isalpha() or ch in "_$":
                self._word()
            else:
                # Stray character (a lone slash, a semicolon, ...).
                # Not our job to catalogue every syntax error; skip it
                # so the rest of the file still gets scanned.
                self.advance()
        return self.tokens, self.findings

    # -- pieces ------------------------------------------------------

    def _comment(self):
        start_line = self.line
        if self.peek(1) == "/":
            while self.pos < len(self.text) and self.peek() != "\n":
                self.advance()
            kind = "// line comment"
        else:
            self.advance(2)
            while self.pos < len(self.text) and not (
                    self.peek() == "*" and self.peek(1) == "/"):
                self.advance()
            if self.pos >= len(self.text):
                self.error("unterminated-comment",
                           "/* comment is never closed", start_line)
            else:
                self.advance(2)
            kind = "/* */ block comment"
        self.error("comment",
                   "%s in a .json file; fine in JSONC, but JSON.parse "
                   "and strict parsers reject it" % kind, start_line)

    def _read_unicode_escape(self):
        """Consume a \\uXXXX escape (the \\u is already consumed).
        Returns the code point, or None if the escape is malformed."""
        digits = self.text[self.pos:self.pos + 4]
        if len(digits) < 4 or any(c not in _HEX for c in digits):
            self.error("invalid-escape",
                       "\\u must be followed by exactly four hex digits")
            # Swallow whatever hex digits there are so we resync.
            while self.peek() in _HEX and self.peek():
                self.advance()
            return None
        self.advance(4)
        return int(digits, 16)

    def _string(self):
        start_line = self.line
        self.advance()  # opening quote
        out = []
        while True:
            if self.pos >= len(self.text) or self.peek() == "\n":
                self.error("unterminated-string",
                           "string starting here is never closed",
                           start_line)
                break
            ch = self.peek()
            if ch == '"':
                self.advance()
                break
            if ord(ch) < 0x20:
                self.error("control-character",
                           "unescaped control character U+%04X inside a "
                           "string; strict parsers reject it" % ord(ch))
                out.append(ch)
                self.advance()
                continue
            if ch != "\\":
                out.append(ch)
                self.advance()
                continue
            # Escape sequence.
            esc_line = self.line
            self.advance()  # backslash
            esc = self.peek()
            if esc in _SIMPLE_ESCAPES:
                out.append(_SIMPLE_ESCAPES[esc])
                self.advance()
            elif esc == "u":
                self.advance()
                code = self._read_unicode_escape()
                if code is None:
                    continue
                if 0xD800 <= code <= 0xDBFF:
                    # High surrogate: only valid as half of a pair.
                    if self.text.startswith("\\u", self.pos):
                        save_pos, save_line = self.pos, self.line
                        self.advance(2)
                        low = self._read_unicode_escape()
                        if low is not None and 0xDC00 <= low <= 0xDFFF:
                            out.append(chr(0x10000
                                           + ((code - 0xD800) << 10)
                                           + (low - 0xDC00)))
                            continue
                        self.pos, self.line = save_pos, save_line
                    self.error(
                        "lone-surrogate",
                        "lone high surrogate \\u%04x with no matching low "
                        "surrogate; it cannot be encoded as UTF-8 and "
                        "breaks strict parsers" % code, esc_line)
                    out.append("\ufffd")
                elif 0xDC00 <= code <= 0xDFFF:
                    self.error(
                        "lone-surrogate",
                        "lone low surrogate \\u%04x with no preceding "
                        "high surrogate; it cannot be encoded as UTF-8 "
                        "and breaks strict parsers" % code, esc_line)
                    out.append("\ufffd")
                else:
                    out.append(chr(code))
            elif esc == "":
                self.error("unterminated-string",
                           "string starting here is never closed",
                           start_line)
                break
            else:
                self.error("invalid-escape",
                           "\\%s is not a valid JSON escape" % esc, esc_line)
                out.append(esc)
                self.advance()
        self.tokens.append(_Token("string", "".join(out), start_line))

    def _single_quoted(self):
        start_line = self.line
        self.error("single-quoted-string",
                   "single-quoted string; JSON requires double quotes",
                   start_line)
        self.advance()
        out = []
        while self.pos < len(self.text) and self.peek() not in "'\n":
            if self.peek() == "\\" and self.peek(1):
                self.advance()
            out.append(self.peek())
            self.advance()
        if self.peek() == "'":
            self.advance()
        self.tokens.append(_Token("string", "".join(out), start_line))

    def _word(self):
        start_line = self.line
        start = self.pos
        while self.peek() and (self.peek().isalnum()
                               or self.peek() in "_$"):
            self.advance()
        word = self.text[start:self.pos]
        if word in ("true", "false", "null"):
            self.tokens.append(_Token("word", word, start_line))
        elif word in ("NaN", "Infinity"):
            self.error("non-json-literal",
                       "%s is not valid JSON; Python's json accepts it, "
                       "JSON.parse and strict parsers reject it" % word,
                       start_line)
            self.tokens.append(_Token("number", word, start_line))
        elif word in ("True", "False", "None", "undefined"):
            hint = {"True": "true", "False": "false",
                    "None": "null", "undefined": "null"}[word]
            self.error("non-json-literal",
                       "%s is not valid JSON (did you mean %s?)"
                       % (word, hint), start_line)
            self.tokens.append(_Token("word", word, start_line))
        else:
            self.error("bare-word",
                       "bare word %r; strings and keys need double "
                       "quotes in JSON" % word, start_line)
            self.tokens.append(_Token("string", word, start_line))

    def _number(self):
        start_line = self.line
        start = self.pos
        if self.peek() == "+":
            self.error("plus-sign",
                       "number with a leading + sign; JSON does not "
                       "allow it, though some lenient parsers do",
                       start_line)
            self.advance()
        elif self.peek() == "-":
            self.advance()

        if self.peek() == "0" and self.peek(1) in "xX":
            self.advance(2)
            while self.peek() and (self.peek() in _HEX
                                   or self.peek() == "_"):
                self.advance()
            self.error("hex-number",
                       "hex number %s; JSON numbers are decimal only"
                       % self.text[start:self.pos], start_line)
            self.tokens.append(
                _Token("number", self.text[start:self.pos], start_line))
            return

        bare_decimal = False
        if self.peek() == ".":
            bare_decimal = True
            self.error("bare-decimal",
                       "number starting with a bare decimal point; "
                       "JSON requires a digit before the point (0.5, "
                       "not .5)", start_line)
            self.advance()
            int_part = ""
        else:
            int_start = self.pos
            while self.peek().isdigit() or self.peek() == "_":
                self.advance()
            int_part = self.text[int_start:self.pos]

        frac_part = None
        if not bare_decimal and self.peek() == ".":
            # Only take the dot if this is not something like "1..2"
            # or a sentence; a dot right after digits in JSON text is
            # part of the number attempt either way.
            self.advance()
            frac_start = self.pos
            while self.peek().isdigit() or self.peek() == "_":
                self.advance()
            frac_part = self.text[frac_start:self.pos]
            if frac_part == "":
                self.error("trailing-decimal",
                           "number ending in a bare decimal point; "
                           "JSON requires a digit after the point",
                           start_line)
        elif bare_decimal:
            frac_start = self.pos
            while self.peek().isdigit() or self.peek() == "_":
                self.advance()
            frac_part = self.text[frac_start:self.pos]

        exp_part = None
        if self.peek() in "eE" and self.peek():
            # Only an exponent if digits (optionally signed) follow,
            # so "1else" does not eat the word.
            nxt = self.peek(1)
            nxt2 = self.peek(2)
            if nxt.isdigit() or (nxt in "+-" and nxt2.isdigit()):
                self.advance()
                if self.peek() in "+-":
                    self.advance()
                exp_start = self.pos
                while self.peek().isdigit() or self.peek() == "_":
                    self.advance()
                exp_part = self.text[exp_start:self.pos]

        raw = self.text[start:self.pos]
        self.tokens.append(_Token("number", raw, start_line))

        if "_" in raw:
            self.error("number-separator",
                       "number %s uses _ as a digit separator; JSON "
                       "does not allow that" % raw, start_line)
        digits_only = int_part.replace("_", "")
        if len(digits_only) > 1 and digits_only.startswith("0"):
            self.error("leading-zero",
                       "number %s has a leading zero; JSON forbids it "
                       "(and some parsers read it as octal)" % raw,
                       start_line)

        clean = raw.replace("_", "")
        is_integer = frac_part is None and exp_part is None \
            and not bare_decimal
        if is_integer:
            magnitude = digits_only.lstrip("0") or "0"
            # Compare by length first: int() on a 10000-digit literal
            # is slow and, on newer Pythons, outright refused.
            if len(magnitude) > 16 or (
                    len(magnitude) == 16
                    and int(magnitude) > JS_MAX_SAFE_INTEGER):
                self.error(
                    "unsafe-integer",
                    "integer %s is outside JavaScript's safe range "
                    "(+/-%d); JSON.parse silently rounds it and the "
                    "original value is lost" % (raw, JS_MAX_SAFE_INTEGER),
                    start_line)
            return
        try:
            value = float(clean)
        except ValueError:
            return
        if value in (float("inf"), float("-inf")):
            self.error("float-overflow",
                       "number %s overflows a double and becomes "
                       "Infinity, which strict JSON cannot represent"
                       % raw, start_line)
        elif value == 0.0 and any(
                c in "123456789"
                for c in clean.lower().split("e")[0]):
            self.warning("float-underflow",
                         "number %s underflows a double and silently "
                         "becomes 0" % raw, start_line)


class _Frame:
    __slots__ = ("kind", "state", "keys", "normalized", "casefolded",
                 "stripped", "line")

    def __init__(self, kind, line):
        self.kind = kind          # "object" or "array"
        self.state = "key" if kind == "object" else "value"
        self.keys = {}            # exact key -> first line
        self.normalized = {}      # NFC form -> (key, line)
        self.casefolded = {}      # casefold -> (key, line)
        self.stripped = {}        # stripped -> (key, line)
        self.line = line


def _check_key(frame, key, line, path, findings):
    if key in frame.keys:
        findings.append(Finding(
            path, line, "error", "duplicate-key",
            "duplicate key %r (first seen on line %d); parsers keep "
            "only the last value and silently drop the earlier one"
            % (key, frame.keys[key])))
        return
    nfc = unicodedata.normalize("NFC", key)
    if nfc in frame.normalized:
        other, other_line = frame.normalized[nfc]
        findings.append(Finding(
            path, line, "warning", "duplicate-key-normalized",
            "key %r differs from %r on line %d only in Unicode "
            "normalization; they look identical and collide in "
            "systems that normalize" % (key, other, other_line)))
    elif key.casefold() in frame.casefolded:
        other, other_line = frame.casefolded[key.casefold()]
        findings.append(Finding(
            path, line, "warning", "duplicate-key-case",
            "key %r differs from %r on line %d only by case; "
            "case-insensitive consumers will see a collision"
            % (key, other, other_line)))
    elif key.strip() in frame.stripped and key.strip():
        other, other_line = frame.stripped[key.strip()]
        findings.append(Finding(
            path, line, "warning", "duplicate-key-whitespace",
            "key %r differs from %r on line %d only by surrounding "
            "whitespace" % (key, other, other_line)))
    frame.keys[key] = line
    frame.normalized.setdefault(nfc, (key, line))
    frame.casefolded.setdefault(key.casefold(), (key, line))
    if key.strip():
        frame.stripped.setdefault(key.strip(), (key, line))


def _check_structure(tokens, path, jsonl, max_depth):
    findings = []
    stack = []
    deepest = 0
    deepest_line = 1
    current_line = None

    def value_done():
        if stack and stack[-1].kind == "object":
            stack[-1].state = "comma"

    for i, tok in enumerate(tokens):
        if jsonl and current_line is not None and tok.line != current_line:
            # Each line is its own document; whatever was open on the
            # previous line does not carry over.
            stack = []
        current_line = tok.line

        if tok.kind == ",":
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            if nxt is not None and nxt.kind in "}]" and (
                    not jsonl or nxt.line == tok.line):
                findings.append(Finding(
                    path, tok.line, "error", "trailing-comma",
                    "trailing comma before %r; fine in JSONC and "
                    "JavaScript, rejected by JSON.parse" % nxt.kind))
            if stack and stack[-1].kind == "object":
                stack[-1].state = "key"
        elif tok.kind == ":":
            if stack and stack[-1].kind == "object":
                stack[-1].state = "value"
        elif tok.kind in "{[":
            stack.append(_Frame(
                "object" if tok.kind == "{" else "array", tok.line))
            if len(stack) > deepest:
                deepest = len(stack)
                deepest_line = tok.line
        elif tok.kind in "}]":
            want = "object" if tok.kind == "}" else "array"
            if stack and stack[-1].kind == want:
                stack.pop()
                value_done()
            elif any(frame.kind == want for frame in stack):
                findings.append(Finding(
                    path, tok.line, "error", "unbalanced-bracket",
                    "%r closes a %s opened on line %d"
                    % (tok.kind, stack[-1].kind, stack[-1].line)))
                # Recover by closing everything up to the match, so
                # one mistake does not cascade into more findings.
                while stack[-1].kind != want:
                    stack.pop()
                stack.pop()
                value_done()
            else:
                findings.append(Finding(
                    path, tok.line, "error", "unbalanced-bracket",
                    "%r with no matching opener" % tok.kind))
        elif tok.kind == "string":
            if stack and stack[-1].kind == "object" and \
                    stack[-1].state in ("key", "comma"):
                # "comma" here means a missing comma before this key;
                # treat it as a key anyway so duplicates still count.
                _check_key(stack[-1], tok.value, tok.line, path, findings)
                stack[-1].state = "colon"
            else:
                value_done()
        else:  # number or word: a scalar value
            value_done()

    if stack and not jsonl:
        frame = stack[-1]
        findings.append(Finding(
            path, frame.line, "error", "unbalanced-bracket",
            "%s opened here is never closed" % frame.kind))
    if deepest > max_depth:
        findings.append(Finding(
            path, deepest_line, "warning", "deep-nesting",
            "nesting reaches %d levels deep (limit %d); recursive "
            "parsers in several languages give up well before this"
            % (deepest, max_depth)))
    return findings


def scan_text(text, path="<text>", jsonl=False,
              max_depth=DEFAULT_MAX_DEPTH):
    """Scan JSON/JSONL source text and return a list of Findings,
    sorted by line."""
    if not text.strip():
        return [Finding(path, 1, "error", "empty-file",
                        "file is empty; an empty file is not valid JSON")]
    scanner = _Scanner(text, path)
    tokens, findings = scanner.run()
    findings.extend(_check_structure(tokens, path, jsonl, max_depth))
    findings.sort(key=lambda f: (f.line, f.code))
    return findings


def scan_bytes(data, path="<bytes>", jsonl=False,
               max_depth=DEFAULT_MAX_DEPTH):
    """Scan raw file bytes, catching encoding traps before decoding."""
    findings = []
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        findings.append(Finding(
            path, 1, "error", "utf16",
            "file is UTF-16 (it starts with a UTF-16 byte order "
            "mark); JSON text exchanged between systems must be "
            "UTF-8 and most parsers will choke on this"))
        text = data.decode("utf-16", errors="replace")
    elif data.startswith(b"\xef\xbb\xbf"):
        findings.append(Finding(
            path, 1, "error", "bom",
            "file starts with a UTF-8 byte order mark; JSON.parse "
            "and strict parsers reject it"))
        text = data[3:].decode("utf-8", errors="replace")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            line = data[:exc.start].count(b"\n") + 1
            findings.append(Finding(
                path, line, "error", "invalid-utf8",
                "file is not valid UTF-8 (first bad byte at offset "
                "%d); JSON text must be Unicode, in practice UTF-8"
                % exc.start))
            text = data.decode("utf-8", errors="replace")
    findings.extend(scan_text(text, path, jsonl=jsonl,
                              max_depth=max_depth))
    findings.sort(key=lambda f: (f.line, f.code))
    return findings


def scan_file(path, max_depth=DEFAULT_MAX_DEPTH):
    with open(path, "rb") as fh:
        data = fh.read()
    return scan_bytes(data, path,
                      jsonl=path.lower().endswith(JSONL_SUFFIXES),
                      max_depth=max_depth)


def collect_files(paths):
    """Expand file and directory arguments into a sorted file list.
    Directories are walked recursively for .json/.jsonl/.ndjson,
    skipping .git, node_modules and friends. A file named directly
    is scanned whatever its extension."""
    files = []
    missing = []
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.lower().endswith(JSON_SUFFIXES):
                        files.append(os.path.join(root, name))
        elif os.path.isfile(path):
            files.append(path)
        else:
            missing.append(path)
    return files, missing


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="json-traps",
        description="Scan JSON/JSONL files for values that silently "
                    "lose data or break stricter parsers: duplicate "
                    "keys, integers JavaScript cannot represent, "
                    "NaN/Infinity, comments, trailing commas, lone "
                    "surrogates, and friends.",
        epilog="finding codes (for --ignore): " + ", ".join(CODES))
    parser.add_argument("paths", nargs="+",
                        help="files or directories to scan (directories "
                             "are searched recursively for .json, "
                             ".jsonl and .ndjson)")
    parser.add_argument("--json", action="store_true",
                        help="print findings as JSON instead of text")
    parser.add_argument("--ignore", action="append", default=[],
                        metavar="CODE",
                        help="do not report this finding code "
                             "(repeatable), e.g. --ignore unsafe-integer")
    parser.add_argument("--max-depth", type=int,
                        default=DEFAULT_MAX_DEPTH, metavar="N",
                        help="warn when nesting goes deeper than N "
                             "levels (default %(default)d)")
    args = parser.parse_args(argv)

    unknown = [c for c in args.ignore if c not in CODES]
    if unknown:
        parser.error("unknown --ignore code(s): %s (see --help)"
                     % ", ".join(unknown))

    files, missing = collect_files(args.paths)
    for path in missing:
        print("json-traps: no such file or directory: %s" % path,
              file=sys.stderr)
    if missing:
        return 2
    if not files:
        print("json-traps: no .json/.jsonl/.ndjson files found",
              file=sys.stderr)
        return 2

    ignored = set(args.ignore)
    findings = []
    for path in files:
        try:
            found = scan_file(path, max_depth=args.max_depth)
        except OSError as exc:
            print("json-traps: cannot read %s: %s" % (path, exc),
                  file=sys.stderr)
            return 2
        findings.extend(f for f in found if f.code not in ignored)

    errors = sum(1 for f in findings if f.severity == "error")
    warnings = len(findings) - errors

    if args.json:
        print(json.dumps({
            "files_scanned": len(files),
            "errors": errors,
            "warnings": warnings,
            "findings": [f._asdict() for f in findings],
        }, indent=2))
    else:
        for finding in findings:
            print(finding)
        if findings:
            print()
        print("json-traps: %d file(s) scanned, %d error(s), "
              "%d warning(s)" % (len(files), errors, warnings))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
