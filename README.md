# www-authenticate-check

Show each challenge in a saved WWW-Authenticate or Proxy-Authenticate field, and where a substring read would pick the wrong value.

[![Checks](https://github.com/bde-labs/www-authenticate-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/www-authenticate-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-blue) ![License](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/www-authenticate-check www-authenticate-check --file samples/rfc-two-challenge.txt
pipx install git+https://github.com/bde-labs/www-authenticate-check
python3 -B -m www_authenticate_check --file samples/rfc-two-challenge.txt
```

For example:

```sh
python3 -B -m www_authenticate_check --file samples/rfc-two-challenge.txt
```

```text
status 401
field www-authenticate
challenge 1 basic params
param 1 realm quoted "simple"
known realm "simple"
challenge 2 newauth params
param 1 realm quoted "apps"
param 2 type token "1"
param 3 title quoted "Login to \"apps\""
known realm "apps"
```

## What it checks

The report lists parsed challenges, parameters, and findings. Use `--naive` to see where a substring reader would pick this value from a different parameter. Use `--json` first for JSON output. Alternatively pass `--status 401 --header 'WWW-Authenticate: Basic realm="r"'`. Exit 0 means no errors, 1 means a finding is an error, and 2 means the input is unreadable.

## Scope and non-goals

The tool reads saved responses only. It does not connect to a server, inspect credentials, fetch metadata, or validate proofs.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.

Questions and ideas are welcome in [Discussions](https://github.com/bde-labs/www-authenticate-check/discussions). Report bugs in [Issues](https://github.com/bde-labs/www-authenticate-check/issues).
