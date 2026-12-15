import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from json_traps import scan_bytes, scan_text  # noqa: E402
from json_traps.cli import main  # noqa: E402


def codes(text, **kwargs):
    return [f.code for f in scan_text(text, **kwargs)]


class TestCleanInput(unittest.TestCase):
    def test_plain_document_is_clean(self):
        text = '{"name": "ada", "scores": [1, 2.5, -3e2], "ok": true,' \
               ' "missing": null}'
        self.assertEqual(scan_text(text), [])

    def test_same_key_in_sibling_objects_is_fine(self):
        text = '{"a": {"id": 1}, "b": {"id": 2}}'
        self.assertEqual(scan_text(text), [])

    def test_trap_looking_strings_are_fine(self):
        # Numbers, NaN and comment markers inside strings are data.
        text = '{"id": "9007199254740993", "note": "NaN // not a ' \
               'comment /* either */", "url": "https://example.com"}'
        self.assertEqual(scan_text(text), [])

    def test_boundary_numbers_are_fine(self):
        text = '[9007199254740991, -9007199254740991, 0, -0, 0.5, ' \
               '1e20, 1.0, 0e999, 5e-324]'
        self.assertEqual(scan_text(text), [])

    def test_valid_surrogate_pair_is_fine(self):
        self.assertEqual(scan_text(r'{"emoji": "\ud83d\ude00"}'), [])


class TestDuplicateKeys(unittest.TestCase):
    def test_duplicate_key_reports_both_lines(self):
        text = '{\n  "timeout": 30,\n  "retries": 3,\n  "timeout": 45\n}'
        findings = scan_text(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "duplicate-key")
        self.assertEqual(findings[0].line, 4)
        self.assertIn("line 2", findings[0].message)
        self.assertEqual(findings[0].severity, "error")

    def test_duplicate_via_unicode_escape(self):
        # "a" and "a" are the same key once decoded.
        self.assertEqual(codes(r'{"a": 1, "\u0061": 2}'),
                         ["duplicate-key"])

    def test_case_only_duplicate_is_a_warning(self):
        findings = scan_text('{"Region": "eu", "region": "us"}')
        self.assertEqual([f.code for f in findings],
                         ["duplicate-key-case"])
        self.assertEqual(findings[0].severity, "warning")

    def test_normalization_only_duplicate(self):
        # NFC "café" vs NFD "cafe" + combining accent: same on screen.
        text = '{"caf\\u00e9": 1, "cafe\\u0301": 2}'
        self.assertEqual(codes(text), ["duplicate-key-normalized"])

    def test_whitespace_only_duplicate(self):
        self.assertEqual(codes('{"name": 1, "name ": 2}'),
                         ["duplicate-key-whitespace"])

    def test_jsonl_duplicates_are_per_line(self):
        text = '{"id": 1}\n{"id": 2}\n{"id": 3, "id": 4}\n'
        findings = scan_text(text, jsonl=True)
        self.assertEqual([f.code for f in findings], ["duplicate-key"])
        self.assertEqual(findings[0].line, 3)


class TestNumbers(unittest.TestCase):
    def test_unsafe_integer(self):
        self.assertEqual(codes('[9007199254740992]'), ["unsafe-integer"])
        self.assertEqual(codes('[-9007199254740993]'), ["unsafe-integer"])

    def test_absurdly_long_integer_does_not_crash(self):
        text = '[' + '9' * 10000 + ']'
        self.assertEqual(codes(text), ["unsafe-integer"])

    def test_float_overflow(self):
        self.assertEqual(codes('[1e400]'), ["float-overflow"])
        self.assertEqual(codes('[-1e400]'), ["float-overflow"])

    def test_float_underflow_is_a_warning(self):
        findings = scan_text('[1e-400]')
        self.assertEqual([f.code for f in findings], ["float-underflow"])
        self.assertEqual(findings[0].severity, "warning")

    def test_leading_zero(self):
        self.assertEqual(codes('[01]'), ["leading-zero"])
        self.assertEqual(codes('[-007]'), ["leading-zero"])

    def test_plus_sign_and_bare_decimal(self):
        self.assertEqual(codes('[+2]'), ["plus-sign"])
        self.assertEqual(codes('[.5]'), ["bare-decimal"])
        self.assertEqual(codes('[1.]'), ["trailing-decimal"])

    def test_hex_and_underscore_numbers(self):
        self.assertEqual(codes('[0xFF]'), ["hex-number"])
        self.assertEqual(codes('[1_000]'), ["number-separator"])


class TestLiteralsAndSyntaxHabits(unittest.TestCase):
    def test_nan_and_infinity(self):
        self.assertEqual(codes('[NaN]'), ["non-json-literal"])
        self.assertEqual(codes('[Infinity]'), ["non-json-literal"])
        self.assertEqual(codes('[-Infinity]'), ["non-json-literal"])

    def test_python_literals(self):
        self.assertEqual(codes('[True, None]'),
                         ["non-json-literal", "non-json-literal"])

    def test_comments(self):
        text = '{\n  // a note\n  "a": 1 /* inline */\n}'
        findings = scan_text(text)
        self.assertEqual([f.code for f in findings],
                         ["comment", "comment"])
        self.assertEqual([f.line for f in findings], [2, 3])

    def test_line_numbers_survive_block_comments(self):
        text = '/* one\n   two\n   three */\n{"a": 1, "a": 2}'
        findings = scan_text(text)
        self.assertEqual(findings[-1].code, "duplicate-key")
        self.assertEqual(findings[-1].line, 4)

    def test_trailing_commas(self):
        self.assertEqual(codes('{"a": 1,}'), ["trailing-comma"])
        self.assertEqual(codes('[1, 2,]'), ["trailing-comma"])
        self.assertEqual(codes('[1, 2]'), [])

    def test_single_quotes_and_bare_words(self):
        self.assertEqual(codes("{'a': 1}"), ["single-quoted-string"])
        self.assertEqual(codes('{a: 1}'), ["bare-word"])


class TestStrings(unittest.TestCase):
    def test_lone_surrogates(self):
        self.assertEqual(codes(r'["\ud800"]'), ["lone-surrogate"])
        self.assertEqual(codes(r'["\udc00"]'), ["lone-surrogate"])
        # High surrogate followed by a non-surrogate escape.
        self.assertEqual(codes(r'["\ud800A"]'), ["lone-surrogate"])

    def test_invalid_escapes(self):
        self.assertEqual(codes(r'["\x41"]'), ["invalid-escape"])
        self.assertEqual(codes(r'["\u12"]'), ["invalid-escape"])

    def test_unescaped_control_character(self):
        self.assertEqual(codes('["a\tb"]'), ["control-character"])
        self.assertEqual(codes(r'["a\tb"]'), [])

    def test_unterminated_string(self):
        self.assertIn("unterminated-string", codes('{"a": "oops}'))


class TestStructureAndEncoding(unittest.TestCase):
    def test_deep_nesting(self):
        text = '[' * 101 + ']' * 101
        findings = scan_text(text)
        self.assertEqual([f.code for f in findings], ["deep-nesting"])
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(scan_text('[' * 100 + ']' * 100), [])

    def test_custom_max_depth(self):
        self.assertEqual(codes('[[[[1]]]]', max_depth=3),
                         ["deep-nesting"])

    def test_unbalanced_brackets(self):
        self.assertEqual(codes('{"a": [1, 2}'), ["unbalanced-bracket"])
        self.assertIn("unbalanced-bracket", codes('{"a": 1'))

    def test_empty_file(self):
        self.assertEqual(codes(''), ["empty-file"])
        self.assertEqual(codes('  \n '), ["empty-file"])

    def test_utf8_bom(self):
        findings = scan_bytes(b'\xef\xbb\xbf{"a": 1}')
        self.assertEqual([f.code for f in findings], ["bom"])

    def test_utf16_file(self):
        findings = scan_bytes('{"a": 1, "a": 2}'.encode('utf-16'))
        found = [f.code for f in findings]
        self.assertIn("utf16", found)
        # Scanning continues after decoding, so the duplicate shows too.
        self.assertIn("duplicate-key", found)

    def test_invalid_utf8_reports_line(self):
        findings = scan_bytes(b'{\n"a": "\xff"\n}')
        bad = [f for f in findings if f.code == "invalid-utf8"]
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0].line, 2)


class TestCli(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def write(self, directory, name, content):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(content)
        return path

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = self.write(tmp, 'clean.json', '{"a": 1}')
            warn = self.write(tmp, 'warn.json', '[1e-400]')
            bad = self.write(tmp, 'bad.json', '{"a": 1, "a": 2}')
            self.assertEqual(self.run_cli([clean])[0], 0)
            self.assertEqual(self.run_cli([warn])[0], 0)  # warnings pass
            code, out, _ = self.run_cli([bad])
            self.assertEqual(code, 1)
            self.assertIn('bad.json:1:', out)
            self.assertEqual(self.run_cli([os.path.join(tmp, 'nope')])[0],
                             2)

    def test_directory_walk_skips_node_modules_and_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, 'ok.json', '{"a": 1}')
            self.write(tmp, 'sub/bad.jsonl', '{"a": 1, "a": 2}\n')
            self.write(tmp, 'node_modules/pkg/bad.json',
                       '{"a": 1, "a": 2}')
            self.write(tmp, '.git/bad.json', '{"a": 1, "a": 2}')
            self.write(tmp, 'notes.txt', '{"a": 1, "a": 2}')
            code, out, _ = self.run_cli([tmp])
            self.assertEqual(code, 1)
            self.assertIn('2 file(s) scanned', out)
            self.assertEqual(out.count('duplicate-key'), 1)

    def test_explicit_file_scanned_whatever_the_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, 'data.txt', '{"a": 1, "a": 2}')
            code, out, _ = self.run_cli([path])
            self.assertEqual(code, 1)
            self.assertIn('duplicate-key', out)

    def test_json_output_and_ignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, 'ids.json',
                              '{"id": 9007199254740993, "id": 1}')
            code, out, _ = self.run_cli(['--json', path])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report['errors'], 2)
            self.assertEqual({f['code'] for f in report['findings']},
                             {'unsafe-integer', 'duplicate-key'})
            code, out, _ = self.run_cli(
                ['--ignore', 'unsafe-integer',
                 '--ignore', 'duplicate-key', path])
            self.assertEqual(code, 0)
            self.assertIn('0 error(s)', out)

    def test_unknown_ignore_code_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, 'a.json', '{}')
            with self.assertRaises(SystemExit):
                self.run_cli(['--ignore', 'nope', path])


if __name__ == '__main__':
    unittest.main()
