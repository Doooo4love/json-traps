# json-traps

A user ID came back from the frontend off by one. Not corrupted,
exactly — rounded. The backend had sent `9007199254740993`, JavaScript
parsed it into the nearest double it could represent, and by the time
anyone looked, the original number was just gone. No error anywhere.
JSON had done exactly what JSON does.

That class of bug is what this tool is for. Plenty of JSON is
technically parseable and still loses data on the way through, or
parses fine in the language that wrote it and explodes in the one that
reads it. Python's `json` module will happily emit `NaN`, which
`JSON.parse` rejects. A config file with the same key twice keeps only
the last value and never mentions the first. A `//` comment left over
from editing a `.jsonc` file breaks every strict parser downstream,
but not the lenient one you tested with.

json-traps scans `.json`, `.jsonl` and `.ndjson` files for these traps
and reports them with file and line numbers. It tokenizes the raw text
itself instead of using Python's `json` module, partly because that
module accepts half the things being checked for, and partly so a file
full of problems gets fully scanned instead of dying on the first one.
Standard-library Python 3.9+, no dependencies, read-only.

It's not on PyPI. Clone it and install from source:

```bash
git clone https://github.com/Doooo4love/json-traps
cd json-traps
pip install .
json-traps /path/to/your/project
```

Or skip the install and run it from the checkout:

```bash
python3 -m json_traps /path/to/your/project
```

Directories are searched recursively, skipping `.git` and
`node_modules`. A file you name directly is scanned whatever its
extension. The exit code is 1 if any errors were found, 0 if the files
are clean or only have warnings, and 2 for usage problems like a path
that doesn't exist — so it drops into CI without ceremony.

## What it looks like

There's a deliberately awful pair of files in `examples/`. Running
`python3 -m json_traps examples` gives:

```
examples/config.json:2: error comment: // line comment in a .json file; fine in JSONC, but JSON.parse and strict parsers reject it
examples/config.json:5: error duplicate-key: duplicate key 'timeout_seconds' (first seen on line 4); parsers keep only the last value and silently drop the earlier one
examples/config.json:6: error unsafe-integer: integer 9007199254740993 is outside JavaScript's safe range (+/-9007199254740991); JSON.parse silently rounds it and the original value is lost
examples/config.json:7: error bare-decimal: number starting with a bare decimal point; JSON requires a digit before the point (0.5, not .5)
examples/config.json:8: error leading-zero: number 01 has a leading zero; JSON forbids it (and some parsers read it as octal)
examples/config.json:9: error plus-sign: number with a leading + sign; JSON does not allow it, though some lenient parsers do
examples/config.json:10: error float-overflow: number 1e400 overflows a double and becomes Infinity, which strict JSON cannot represent
examples/config.json:11: warning float-underflow: number 1e-400 underflows a double and silently becomes 0
examples/config.json:12: error non-json-literal: NaN is not valid JSON; Python's json accepts it, JSON.parse and strict parsers reject it
examples/config.json:13: error lone-surrogate: lone high surrogate \ud800 with no matching low surrogate; it cannot be encoded as UTF-8 and breaks strict parsers
examples/config.json:15: warning duplicate-key-case: key 'region' differs from 'Region' on line 14 only by case; case-insensitive consumers will see a collision
examples/config.json:16: error trailing-comma: trailing comma before ']'; fine in JSONC and JavaScript, rejected by JSON.parse
examples/config.json:16: error trailing-comma: trailing comma before '}'; fine in JSONC and JavaScript, rejected by JSON.parse
examples/events.jsonl:1: error duplicate-key: duplicate key 'user_id' (first seen on line 1); parsers keep only the last value and silently drop the earlier one
examples/events.jsonl:1: error unsafe-integer: integer 1234567890123456789 is outside JavaScript's safe range (+/-9007199254740991); JSON.parse silently rounds it and the original value is lost
examples/events.jsonl:2: error non-json-literal: Infinity is not valid JSON; Python's json accepts it, JSON.parse and strict parsers reject it

json-traps: 2 file(s) scanned, 14 error(s), 2 warning(s)
```

## What it checks

Errors are things that break a strict parser or silently destroy a
value:

- duplicate keys in an object (including duplicates hiding behind
  `\u` escapes, like `"a"` and `"\u0061"`)
- integers outside JavaScript's safe range, ±9007199254740991
- floats that overflow to Infinity, like `1e400`
- `NaN`, `Infinity`, `-Infinity`, and Python/JS-isms like `True`,
  `None` and `undefined`
- `//` and `/* */` comments, trailing commas, single-quoted strings,
  bare unquoted words
- numbers JSON forbids but lenient parsers accept: `01`, `+2`, `.5`,
  `1.`, `0xFF`, `1_000`
- lone surrogate escapes like `\ud800`, invalid escapes, unescaped
  control characters in strings
- a UTF-8 byte order mark, UTF-16 files, invalid UTF-8, empty files,
  unbalanced brackets

Warnings are things that parse fine but tend to bite later:

- keys that differ only by case (`Region` vs `region`), only by
  Unicode normalization (NFC vs NFD `café`), or only by surrounding
  whitespace
- floats that underflow to 0, like `1e-400`
- nesting deeper than 100 levels (`--max-depth` to change it), since
  recursive parsers in several languages give up well before the
  depths a generated file can reach

For JSONL, each line is treated as its own document, so the same key
on different lines is fine and duplicates are caught within a line.

## Silencing a check

If your IDs really are big integers and every consumer is known to
handle them (or they're strings everywhere it matters — in which case
they wouldn't be flagged), turn that one check off:

```bash
json-traps --ignore unsafe-integer path/to/project
```

`--ignore` takes a finding code, can be repeated, and `--help` lists
all the codes. There's also `--json` if you want the findings as JSON
for some other tool to chew on.

## Limitations

This is a trap detector, not a JSON validator. It deliberately keeps
going after problems, so it won't catch every syntax error — a missing
comma between two values, say, sails right past. Run a real parser if
you need to know a file is valid; run this to find out whether a valid
file is quietly losing something.

A few specific things to know:

- Only integer literals are checked against the JavaScript safe range.
  `1e20` is a float and isn't flagged, even though it can't represent
  every integer near it either. If exactness matters at that
  magnitude, it should probably be a string anyway.
- Duplicate detection works per object, but the scanner is tolerant
  about structure, so in a badly malformed file the notion of "the
  same object" is approximate.
- JSONL lines are assumed to be complete documents. A pretty-printed
  object spread over several lines in a `.jsonl` file will confuse it,
  though arguably that file is already confused.
- It doesn't check for duplicate values, schema problems, or numbers
  that are merely imprecise in the usual floating-point way. `0.1`
  is fine. It's always been fine. It's fine.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
