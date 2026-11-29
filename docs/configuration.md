# Configuration

LogSentry reads TOML configuration files when given `--config`. The
`config/logsentry.example.toml` file shows the supported settings:

- `[logging].level` accepts `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`.
- `[analysis].log_files` is a list of paths to log files. Relative paths remain
  relative; paths are not resolved or checked for existence while loading.

Both sections and their settings are optional. Unknown keys and invalid values
are rejected so that misspellings do not silently change behavior. Ingestion
currently accepts its input path directly on the command line; configured
`analysis.log_files` values are reserved for later integration.

The optional `[detection]` table configures the authentication detection
engine. It controls per-IP failure thresholds and windows, successful-login
correlation, alert cooldown, and upper bounds on retained state. See
[detection.md](detection.md) for rule definitions and defaults.
