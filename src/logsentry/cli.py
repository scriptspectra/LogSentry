"""Command-line entry point for LogSentry."""

import argparse
from pathlib import Path

from logsentry import __version__
from logsentry.config import ConfigError, load_config
from logsentry.logging_config import configure_logging


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="Linux-focused security log analysis foundation.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="load settings from a TOML configuration file",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main() -> int:
    """Run the command-line interface."""
    parser = build_parser()
    args = parser.parse_args()

    if args.config is not None:
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            parser.error(str(exc))
        configure_logging(config.logging_level)

    return 0
