# Configuration

LogSentry reads TOML configuration files when given `--config`. The
`config/logsentry.example.toml` file shows the supported settings:

- `[logging].level` accepts `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`.
- `[analysis].log_files` is a list of paths to log files. Relative paths remain
  relative; paths are not resolved or checked for existence while loading.

Both sections and their settings are optional. Unknown keys and invalid values
are rejected so that misspellings do not silently change behavior. Configuration
currently provides setup only; log analysis and threat detection are not yet
implemented.
