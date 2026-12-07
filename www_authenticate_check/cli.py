"""Inspect saved HTTP authentication challenges without making requests."""
import json
import re
import sys
from typing import Any, Callable, Optional, Sequence, TextIO, Tuple

TOKEN = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
KNOWN = ('realm', 'scope', 'error', 'error_description', 'error_uri', 'resource_metadata', 'acr_values', 'max_age')
ORDER = ('malformed', 'duplicate', 'lookalike-name', 'bearer-params', 'unknown-error-code', 'error-status', 'basic-realm', 'basic-charset', 'basic-unknown', 'scope-char', 'error-char', 'error-description-char', 'error-uri-char', 'max-age-bad', 'error-without-request', 'too-many')
TARGETS = ('www-authenticate', 'proxy-authenticate')


def finding(level: str, code: str, field: str, challenge: int = 0, offset: Optional[int] = None, name: Optional[str] = None, value: Optional[str] = None, names: Optional[list[str]] = None, status: Optional[int] = None) -> dict[str, Any]:
    return dict(level=level, code=code, field=field, challenge=challenge, offset=offset, name=name, value=value, names=names, status=status)


def read_input(argv: Sequence[str], opener: Callable[[str], bytes]) -> Tuple[int, dict[str, str], bool, bool, Optional[str]]:
    args = list(argv[1:])
    as_json = bool(args and args[0] == '--json')
    if as_json:
        args.pop(0)
    opts = {}
    headers = []
    while args:
        flag = args.pop(0)
        if flag not in ('--naive', '--file', '--status', '--header', '--request-had-token') or (flag != '--header' and flag in opts):
            raise ValueError()
        if flag == '--naive':
            opts[flag] = True
            continue
        if not args or args[0].startswith('--'):
            raise ValueError()
        value = args.pop(0)
        if flag == '--header':
            headers.append(value)
        else:
            opts[flag] = value
    if opts.get('--request-had-token', 'no') not in ('yes', 'no'):
        raise ValueError()
    if '--file' in opts:
        if '--status' in opts or headers:
            raise ValueError()
        data = opener(opts['--file'])
        if not isinstance(data, bytes) or len(data) > 65536:
            raise ValueError()
        if any(c not in (9, 10, 13) and not 32 <= c <= 126 for c in data) or re.search(b'\r(?!\n)', data):
            raise ValueError()
        lines = data.decode('ascii').split('\n')
        if lines[-1] == '':
            lines.pop()
        lines = [line[:-1] if line.endswith('\r') else line for line in lines]
        if not lines or len(lines[0]) > 2048 or not re.fullmatch(r'HTTP/[0-9]\.[0-9] ([0-9]{3}) [\x20-\x7e]{0,80}', lines[0]):
            raise ValueError()
        status = int(lines[0][9:12])
        headers = []
        for line in lines[1:]:
            if not line:
                break
            headers.append(line)
    else:
        if '--status' not in opts or not re.fullmatch(r'[0-9]{3}', opts['--status']):
            raise ValueError()
        status = int(opts['--status'])
    if len(headers) > 64:
        raise ValueError()
    fields = {}
    counts = {}
    for line in headers:
        if len(line) > 2048 or not line or line[0] in ' \t':
            raise ValueError()
        match = re.fullmatch(r"([!#$%&'*+\-.^_`|~0-9A-Za-z]+): ?([\t\x20-\x7e]*)", line)
        if not match:
            raise ValueError()
        name, value = match.group(1).lower(), match.group(2)
        if name in TARGETS:
            counts[name] = counts.get(name, 0) + 1
            if counts[name] > 8:
                raise ValueError()
            fields.setdefault(name, []).append(value)
    return status, {k: ', '.join(v) for k, v in fields.items()}, bool(opts.get('--naive')), as_json, opts.get('--request-had-token')


def parse_field(name: str, raw: str) -> Tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    challenges, pre = [], []
    n = len(raw)
    i = 0
    def word(pos: int) -> int:
        end = pos
        while end < n and raw[end] in TOKEN:
            end += 1
        return end
    def spaces(pos: int) -> int:
        while pos < n and raw[pos] in ' \t':
            pos += 1
        return pos
    def param_start(pos: int) -> bool:
        end = word(pos)
        eq = spaces(end)
        return end > pos and eq < n and raw[eq] == '='
    def parse_value(pos: int) -> Tuple[Optional[Tuple[str, str]], int, Optional[int]]:
        if pos >= n:
            return None, pos, None
        if raw[pos] != '"':
            end = word(pos)
            return (('token', raw[pos:end]) if end > pos else None), end, None
        start = pos
        pos += 1
        chars = []
        while pos < n:
            if raw[pos] == '"':
                return ('quoted', ''.join(chars)), pos + 1, None
            if raw[pos] == '\\':
                if pos + 1 == n:
                    return None, n, pos
                pos += 1
            chars.append(raw[pos])
            pos += 1
        return None, n, start
    def malformed(ch: Optional[dict[str, Any]], offset: int) -> None:
        dest = ch['_findings'] if ch else pre
        dest.append(finding('error', 'malformed', name, ch['index'] if ch else 0, offset=offset))
    while i < n:
        i = spaces(i)
        if i >= n:
            break
        if raw[i] == ',':
            j = spaces(i + 1)
            if j > i + 1 and j < n and raw[j] == ',':
                pre.append(finding('note', 'empty-element', name, offset=j))
            i += 1
            continue
        start = i
        end = word(i)
        if end == i:
            malformed(challenges[-1] if challenges else None, i)
            comma = raw.find(',', i)
            if comma < 0:
                break
            i = comma
            continue
        if param_start(i):
            malformed(challenges[-1] if challenges else None, i)
            eq = spaces(end)
            valpos = spaces(eq + 1)
            _, i, fatal = parse_value(valpos)
            if fatal is not None:
                break
            if i <= valpos:
                i = valpos
            while i < n and raw[i] != ',':
                i += 1
            continue
        if len(challenges) == 32:
            pre.append(finding('error', 'too-many', name, value='challenge'))
            break
        ch = dict(index=len(challenges) + 1, scheme=raw[i:end].lower(), kind='absent', token68=None, params=[], _findings=[])
        challenges.append(ch)
        i = end
        if i >= n or raw[i] == ',':
            continue
        if raw[i] != ' ':
            malformed(ch, i)
            comma = raw.find(',', i)
            if comma < 0:
                break
            i = comma
            continue
        while i < n and raw[i] == ' ':
            i += 1
        if i >= n or raw[i] == ',':
            continue
        if raw[i] == '\t':
            malformed(ch, i)
            comma = raw.find(',', i)
            if comma < 0:
                break
            i = comma
            continue
        end = word(i)
        eq = spaces(end)
        after = spaces(eq + 1) if eq < n and raw[eq] == '=' else eq
        is_params = end > i and eq < n and raw[eq] == '=' and (after >= n or raw[after] in ',"' or raw[after] in TOKEN)
        if not is_params:
            match = re.match(r'[A-Za-z0-9._~+/-]+=*', raw[i:])
            if match:
                ch['kind'] = 'token68'
                ch['token68'] = match.group()
                i += len(match.group())
            else:
                malformed(ch, i)
                comma = raw.find(',', i)
                if comma < 0:
                    break
                i = comma
                continue
            i = spaces(i)
            if i < n and raw[i] != ',':
                malformed(ch, i)
                comma = raw.find(',', i)
                if comma < 0:
                    break
                i = comma
            continue
        ch['kind'] = 'params'
        stop = False
        while i < n:
            start = i
            end = word(i)
            eq = spaces(end)
            if len(ch['params']) == 32:
                ch['_findings'].append(finding('error', 'too-many', name, ch['index'], value='param'))
                stop = True
                break
            valpos = spaces(eq + 1)
            value, i, fatal = parse_value(valpos)
            if fatal is not None:
                malformed(ch, fatal)
                stop = True
                break
            if value is None:
                malformed(ch, eq)
                i = valpos
            else:
                ch['params'].append(dict(index=len(ch['params']) + 1, name=raw[start:end].lower(), form=value[0], value=value[1]))
            i = spaces(i)
            if i < n and raw[i] != ',':
                malformed(ch, i)
                comma = raw.find(',', i)
                if comma < 0:
                    i = n
                    break
                i = comma
            if i >= n:
                break
            j = spaces(i + 1)
            while j < n and raw[j] == ',':
                if j > i + 1:
                    pre.append(finding('note', 'empty-element', name, offset=j))
                i = j
                j = spaces(i + 1)
            if j < n and param_start(j):
                i = j
                continue
            i = j
            break
        if stop:
            break
    return challenges, pre


def apply_rules(field: str, ch: dict[str, Any], status: int, request: Optional[str]) -> None:
    fs = ch['_findings']
    idx = ch['index']
    def add(level: str, code: str, **kwargs: Any) -> None:
        fs.append(finding(level, code, field, idx, **kwargs))
    seen, duplicates = set(), set()
    params = ch['params']
    for p in params:
        name, value = p['name'], p['value']
        if name in seen and name not in duplicates:
            add('error', 'duplicate', name=name)
            duplicates.add(name)
        seen.add(name)
        if name not in KNOWN:
            matches = [k for k in KNOWN if name.startswith(k) or name.endswith(k)]
            if matches:
                add('warn', 'lookalike-name', name=name, names=matches)
        if ch['scheme'] in ('bearer', 'dpop') and name == 'error':
            expected = {'invalid_request': 400, 'invalid_token': 401, 'insufficient_scope': 403, 'insufficient_user_authentication': None}
            if value not in expected:
                add('warn', 'unknown-error-code', value=value)
            elif expected[value] is not None and status != expected[value]:
                add('warn', 'error-status', value=value, status=status)
        if ch['scheme'] == 'basic':
            if name == 'charset' and value.lower() != 'utf-8':
                add('error', 'basic-charset', value=value)
            elif name not in ('realm', 'charset'):
                add('note', 'basic-unknown', name=name)
        if ch['scheme'] != 'dpop':
            if name in ('scope', 'error', 'error_description', 'error_uri'):
                minimum = 33 if name == 'error_uri' else 32
                if any(ord(c) < minimum or ord(c) > 126 or c in '"\\' for c in value):
                    add('error', name.replace('_', '-') + '-char', value=value)
            if name == 'max_age' and not re.fullmatch(r'0|[1-9][0-9]{0,18}', value):
                add('error', 'max-age-bad', value=value)
    if ch['scheme'] == 'bearer' and (ch['kind'] != 'params' or not params):
        add('error', 'bearer-params')
    if ch['scheme'] == 'basic' and 'realm' not in seen:
        add('error', 'basic-realm')
    if ch['scheme'] in ('bearer', 'dpop') and 'error' in seen and request != 'yes':
        add('note', 'error-without-request')
    fs.sort(key=lambda f: (ORDER.index(f['code']), f['offset'] or 0, f['name'] or ''))


def render_finding(f: dict[str, Any]) -> str:
    code = f['code']
    if code in ('malformed', 'empty-element'):
        detail = str(f['offset'])
    elif code in ('duplicate', 'basic-unknown'):
        detail = f['name']
    elif code == 'lookalike-name':
        detail = f['name'] + ' ' + '+'.join(f['names'])
    elif code == 'too-many':
        detail = f['value']
    elif f['value'] is not None:
        detail = json.dumps(f['value'], ensure_ascii=True)
        if code == 'error-status':
            detail += ' ' + str(f['status'])
    else:
        detail = '-'
    return 'finding {} {} {} {} {}'.format(f['level'], code, f['field'], f['challenge'], detail)


def build_report(status: int, raw_fields: dict[str, str], naive: bool, request: Optional[str]) -> Tuple[dict[str, Any], str]:
    fields, findings, lines = [], [], ['status {}'.format(status)]
    required = 'www-authenticate' if status == 401 else 'proxy-authenticate' if status == 407 else None
    for name, raw in raw_fields.items():
        challenges, pre = parse_field(name, raw)
        lines.append('field ' + name)
        lines.extend(render_finding(f) for f in pre)
        findings.extend(pre)
        for ch in challenges:
            apply_rules(name, ch, status, request)
            lines.append('challenge {} {} {}'.format(ch['index'], ch['scheme'], ch['kind']))
            if ch['token68'] is not None:
                lines.append('token68 ' + json.dumps(ch['token68'], ensure_ascii=True))
            for p in ch['params']:
                lines.append('param {} {} {} {}'.format(p['index'], p['name'], p['form'], json.dumps(p['value'], ensure_ascii=True)))
            for p in ch['params']:
                if p['name'] in KNOWN:
                    lines.append('known {} {}'.format(p['name'], json.dumps(p['value'], ensure_ascii=True)))
            fs = ch.pop('_findings')
            lines.extend(render_finding(f) for f in fs)
            findings.extend(fs)
        field = dict(name=name, challenges=challenges)
        if naive:
            field['naive'] = {}
            for key in KNOWN:
                m = re.search(re.escape(key) + r'=(?:"([^"]+)"|([^\s,]+))', raw)
                value = (m.group(1) if m.group(1) is not None else m.group(2)) if m else None
                field['naive'][key] = value
                lines.append('naive {} {}'.format(key, 'none' if value is None else json.dumps(value, ensure_ascii=True)))
        fields.append(field)
        if name == required and not challenges:
            f = finding('error', 'no-challenge', name)
            findings.append(f)
            lines.append(render_finding(f))
    if required and required not in raw_fields:
        f = finding('error', 'no-challenge', required)
        findings.append(f)
        lines.append(render_finding(f))
    return dict(status=status, fields=fields, findings=findings), '\n'.join(lines) + '\n'


def default_opener(path: str) -> bytes:
    with open(path, 'rb') as stream:
        return stream.read(65537)


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None, opener: Optional[Callable[[str], bytes]] = None) -> int:
    if argv is None:
        argv = sys.argv
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    try:
        status, fields, naive, as_json, request = read_input(argv, opener or default_opener)
        report, text = build_report(status, fields, naive, request)
    except (OSError, UnicodeError, RecursionError, TypeError, ValueError):
        stderr.write('www-authenticate-check: unreadable\n')
        return 2
    stdout.write(json.dumps(report, ensure_ascii=True, separators=(',', ':')) + '\n' if as_json else text)
    return int(any(f['level'] == 'error' for f in report['findings']))
