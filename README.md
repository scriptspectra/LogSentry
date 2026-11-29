# LogSentry

LogSentry is an open-source, Linux-focused tool for security log analysis and
threat detection. It targets Python 3.12+ and Ubuntu under WSL2. The current
phase ingests and parses supported Linux OpenSSH authentication records into
normalized events; detection and correlation features are not implemented yet.

## Requirements

- Python 3.12 or newer
- Ubuntu or another Linux environment (including Ubuntu WSL2)

## Install for development

From the project directory, create and activate a virtual environment, then
install the package and development tools:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --editable . pytest ruff
```

Check the installed command:

```bash
logsentry --version
```

## Configuration

Copy `config/logsentry.example.toml` and pass the new file to the CLI:

```bash
logsentry --config /path/to/logsentry.toml
```

The supported settings are documented in [docs/configuration.md](docs/configuration.md).
The configuration loader validates structure and values. Log files are passed
directly to the ingestion command.

## Ingest authentication logs

Provide a readable authentication log file (for example, a copy of
`/var/log/auth.log` that your user can read):

```bash
logsentry ingest /path/to/auth.log
```

Traditional syslog timestamps omit their year and timezone. By default LogSentry
infers the closest year around the machine's current local time. For archived
logs, specify the year explicitly:

```bash
logsentry ingest /path/to/auth.log --year 2025
```

The [ingestion guide](docs/ingestion.md) describes supported messages, timestamp
assumptions, output, and limitations. The fixture at
`tests/fixtures/synthetic_auth.log` is synthetic test data; it was not collected
from a real system.

## Development checks

```bash
pytest -v
ruff check .
ruff format --check .
```

## License

LogSentry is distributed under the MIT License. See [LICENSE](LICENSE).
# LogSentry
# LogSentry
