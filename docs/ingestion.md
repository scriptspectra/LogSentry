# Authentication log ingestion

LogSentry's `ingest` command reads a specified file incrementally; it does not
require root privileges when the current user can read that file:

```bash
logsentry ingest /path/to/auth.log
logsentry ingest /path/to/auth.log --year 2025
```

For example, the synthetic test fixture produces a summary like:

```text
Ingestion summary: tests/fixtures/synthetic_auth.log
Lines processed: 6
Supported events: 4
Unsupported lines: 1
Malformed lines: 1

Sample events (up to 5):
  2026-11-29 09:12:31 (local time; timezone unspecified) type=authentication_failure host=ubuntu service=sshd pid=1234 username=admin method=password source_ip=192.168.1.10 source_port=54321
```

`tests/fixtures/synthetic_auth.log` contains invented examples for testing. It
is not a capture of `/var/log/auth.log` or any other real machine.

## Supported records

The initial parser recognizes traditional syslog headers of the form
`Nov 29 09:12:31 hostname sshd[pid]: message` and these message families:

- Failed and accepted SSH password or public-key authentication.
- The `Invalid user` SSH message, including failed attempts marked `invalid user`.
- SSH connection-closed and disconnected messages.
- `pam_unix(sshd:auth)` authentication failure records.

Only recognized messages from `sshd` and `sshd-session` are normalized. Other
well-formed syslog records, including unrelated sshd messages, are **unsupported**:
they are counted and retained as issues, not treated as authentication events.
A **malformed** line has an invalid syslog header, timestamp, address, port, or
encoding. Malformed lines are reported with their line numbers; they do not stop
the rest of the file from being processed.

Each event retains its raw input line and source file. Missing username,
process ID, address, or port values remain `None`. Addresses are validated as
IPv4 or IPv6; source ports must be in the range 1–65535.

## Timestamp assumptions

Traditional syslog timestamps contain month, day, and time, but no year or
timezone. Parsed `datetime` values are therefore naive local wall-clock times;
they are **not UTC timestamps** and do not claim a timezone.

By default, the parser chooses the valid date nearest the local current time
from the current year and its adjacent years. This permits year-boundary logs
such as December 31 followed by January 1 to resolve consistently. Use
`--year` for archived files when the intended year is known. The parser API
also accepts an explicit reference time for deterministic processing and tests.
When the timestamp or inferred year is invalid or ambiguous, the line is
reported as malformed instead of receiving a fabricated timestamp.

## Limitations

- Only traditional syslog-style OpenSSH/PAM records listed above are parsed;
  journald JSON, auditd, non-SSH PAM, and other distributions' formats are not.
- The parser does not perform detection, correlation, enrichment, or alerting.
- Timezone conversion is intentionally not attempted because the source record
  does not include timezone data. For logs generated in another timezone, supply
  an appropriate reference to the parser API; the CLI's year option only selects
  a calendar year.
- Ingestion retains parsed events and line-level issues in memory for its
  result, though it reads the source file one line at a time.
