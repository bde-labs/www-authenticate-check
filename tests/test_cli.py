import io
import json
import unittest
from pathlib import Path
from www_authenticate_check.cli import main
from tests.examples import SAMPLES
from tests.fixtures import REPORTS, VALUES, NAMES, JSON_REPORTS


def run(args, data=None):
    out, err = io.StringIO(), io.StringIO()
    code = main(['test'] + args, out, err, (lambda path: data) if data is not None else None)
    return code, out.getvalue(), err.getvalue()


def case(number):
    if number <= 21:
        files = ['rfc-two-challenge', 'repeated-field', 'decoy-error-scope', 'custom-scope', 'decoy-resource-metadata', 'scope-escaped-quote', 'basic-charset-first', None, 'basic-realm-escape', 'bare-bearer', 'duplicate-scope', 'invalid-token-403', 'invalid-token-403', 'unterminated-quote', 'token68', 'token68', 'mixed-case-bearer', 'bws-realm', 'scope-quoted-comma', 'scope-unquoted-split', 'proxy-407']
        if number == 8:
            return ['--status', '401', '--header', 'WWW-Authenticate: Basic charset="utf-8", realm=r'], None
        data = (Path('samples') / (files[number-1] + '.txt')).read_bytes()
        if number == 16:
            data = data.replace(b'Negotiate', b'Bearer')
        flags = ['--naive'] if number in (3, 4, 5, 6) else []
        if number == 13:
            flags += ['--request-had-token', 'yes']
        return flags + ['--file', 'sample'], data
    status = '403' if number == 40 else '400' if number == 42 else '200' if number == 67 else '407' if number == 69 else '401'
    args = ['--naive'] if number in (64, 65, 66) else []
    args += ['--status', status]
    if number == 45:
        args += ['--request-had-token', 'no']
        value = 'Bearer error="nope"'
    else:
        value = VALUES.get(number, '')
    if number not in (66, 67):
        field = 'Proxy-Authenticate' if number == 68 else 'WWW-Authenticate'
        if number == 68:
            value = 'Basic realm="a"'
        if number == 69:
            value = 'Basic realm="a"'
        if number == 75:
            args += ['--header', 'Proxy-Authenticate: Basic realm="p"', '--header', 'WWW-Authenticate: Basic realm="w"']
        else:
            args += ['--header', field + ': ' + value]
    return args, None


class ContractTests(unittest.TestCase):
    def test_too_many_challenges(self):
        args = ['--status', '401', '--header', 'WWW-Authenticate: ' + ', '.join(['Basic realm="a"'] * 33)]
        code, output, _ = run(args)
        self.assertEqual(code, 1)
        self.assertEqual(sum(line.startswith('challenge ') for line in output.splitlines()), 32)
        self.assertIn('finding error too-many www-authenticate 0 challenge\n', output)
        self.assertNotIn('challenge 33', output)
        self.assertLess(output.index('finding error too-many www-authenticate 0 challenge\n'), output.index('challenge 1 '))
        f = json.loads(run(['--json'] + args)[1])['findings'][0]
        self.assertEqual((f['challenge'], f['value'], f['offset'], f['name'], f['names'], f['status']), (0, 'challenge', None, None, None, None))

    def test_too_many_params(self):
        value = 'Bearer ' + ', '.join('p{}=a'.format(i) for i in range(33)) + ', Basic realm="z"'
        args = ['--status', '401', '--header', 'WWW-Authenticate: ' + value]
        code, output, _ = run(args)
        self.assertEqual(code, 1)
        self.assertEqual(sum(line.startswith('param ') for line in output.splitlines()), 32)
        self.assertIn('finding error too-many www-authenticate 1 param\n', output)
        self.assertNotIn('challenge 2', output)
        f = json.loads(run(['--json'] + args)[1])['findings'][0]
        self.assertEqual((f['challenge'], f['value'], f['offset'], f['name'], f['names'], f['status']), (1, 'param', None, None, None, None))
        value = 'Bearer foo=a, foo=b, ' + ', '.join('p{}=a'.format(i) for i in range(2, 33))
        _, output, _ = run(['--status', '401', '--header', 'WWW-Authenticate: ' + value])
        self.assertEqual([line for line in output.splitlines() if line.startswith('finding ')], [
            'finding error duplicate www-authenticate 1 foo',
            'finding error too-many www-authenticate 1 param',
        ])

    def test_json_matches_text(self):
        for number, expected in REPORTS.items():
            args, data = case(number)
            text_code, _, _ = run(args, data)
            json_code, output, error = run(['--json'] + args, data)
            self.assertEqual((json_code, error), (text_code, ''), number)
            self.assertIsInstance(json.loads(output), dict)
        code, output, _ = run(['--json', '--status', '401', '--header', 'WWW-Authenticate: Basic realm="r"'])
        self.assertEqual(output, '{"status":401,"fields":[{"name":"www-authenticate","challenges":[{"index":1,"scheme":"basic","kind":"params","token68":null,"params":[{"index":1,"name":"realm","form":"quoted","value":"r"}]}]}],"findings":[]}\n')
        for number, expected in ((12, JSON_REPORTS[1]), (3, JSON_REPORTS[2])):
            args, data = case(number)
            self.assertEqual(run(['--json'] + args, data)[1], expected)

    def test_eight_field_lines(self):
        args = ['--status', '401'] + ['--header', 'WWW-Authenticate: Basic realm="r"'] * 8
        self.assertEqual(run(args)[0], 0)

    def test_crlf_matches_lf(self):
        data = b'HTTP/1.1 401 OK\nWWW-Authenticate: Basic realm="r"\n\n'
        self.assertEqual(run(['--file', 'sample'], data), run(['--file', 'sample'], data.replace(b'\n', b'\r\n')))

    def test_unreadable_argv(self):
        cases = [[], ['--json'], ['--status', 'x'], ['--status', '401', '--json'], ['--json', '--json'], ['--header', 'x'], ['--status', '401', '--header', 'x'], ['--naive'], ['--file', 'x', '--status', '401'], ['--file', 'x', '--header', 'X: y'], ['--unknown'], ['extra'], ['--status', '401', '--status', '401'], ['--status', '401', '--request-had-token', 'maybe'], ['--request-had-token', 'yes'], ['--status', '401', '--header', 'X: \x7f']]
        cases += [[flag] for flag in ('--file', '--status', '--header', '--request-had-token')]
        cases += [[flag, '--naive'] for flag in ('--file', '--status', '--header', '--request-had-token')]
        for args in cases:
            self.assertEqual(run(args), (2, '', 'www-authenticate-check: unreadable\n'))

    def test_unreadable_bytes(self):
        prefix = b'HTTP/1.1 401 OK\n'
        cases = (b'', prefix + b'\n\xff', b'HTTP/1.1 401 OK\rX', b' ' * 65537, prefix + b' folded\n', prefix + b'X: y\n' * 65, prefix + b'WWW-Authenticate: Basic realm="r"\n' * 9, b'HTTP/1.1 401\n', b'HTTP/1.1 401 ' + b'x' * 81, b'HTTP/1.1 401 ' + b'x' * 2036, prefix + b'X: ' + b'x' * 2046)
        for data in cases:
            self.assertEqual(run(['--file', 'sample'], data), (2, '', 'www-authenticate-check: unreadable\n'))
        for result in (None, 'text', OSError(), UnicodeError(), RecursionError(), TypeError(), ValueError()):
            def opener(_):
                if isinstance(result, Exception):
                    raise result
                return result
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main(['test', '--file', 'x'], out, err, opener), 2)
            self.assertEqual((out.getvalue(), err.getvalue()), ('', 'www-authenticate-check: unreadable\n'))

    def test_sample_files_match_examples(self):
        for filename, naive, code, expected in SAMPLES:
            data = (Path('samples') / filename).read_bytes()
            self.assertTrue(data.endswith(b'\n\n'))
            self.assertNotIn(b'\r', data)
            self.assertEqual(run((['--naive'] if naive else []) + ['--file', filename], data), (code, expected, ''))


def make_test(number):
    def test(self):
        args, data = case(number)
        expected = REPORTS[number]
        code = int('finding error ' in expected)
        self.assertEqual(run(args, data), (code, expected, ''))
    return test


for number in REPORTS:
    setattr(ContractTests, NAMES[number], make_test(number))
