# LogSentry

LogSentry is an open-source, Linux-focused foundation for security log analysis
and threat detection. It targets Python 3.12+ and Ubuntu under WSL2. Detection
features are not implemented yet; the initial project provides packaging, a
command-line entry point, logging setup, and validated TOML configuration.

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
The configuration loader validates structure and values but does not open or
analyze configured log files.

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
