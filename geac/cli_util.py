#!/usr/bin/env python3
"""
GEAC CLI Tool

Introspect and audit access control on models.

Usage:
    geac who-can --model User --field ssn --principal alice
    geac schema --model User
    geac audit-dump --model Document --principal user-123
"""

import argparse
import json
import sys
from typing import Any, Dict
from dataclasses import asdict

from .core import AccessContext, AccessAction, ModelSchema


class GeacCLI:
    """Command-line interface for GEAC introspection."""

    def __init__(self):
        self.parser = argparse.ArgumentParser(
            description="GEAC: Graph-Embedded Access Control CLI"
        )
        self.subparsers = self.parser.add_subparsers(
            dest="command", help="Command to run"
        )
        self._setup_commands()

    def _setup_commands(self):
        """Register CLI commands."""
        # who-can command
        who_can = self.subparsers.add_parser(
            "who-can", help="Check who can perform an action on a field"
        )
        who_can.add_argument("--model", required=True, help="Model class name")
        who_can.add_argument("--field", required=True, help="Field name")
        who_can.add_argument(
            "--action", default="read", help="Action (read/write/delete)"
        )
        who_can.add_argument("--principal", help="Optional: check specific principal")

        # schema command
        schema = self.subparsers.add_parser("schema", help="Display model schema")
        schema.add_argument("--model", required=True, help="Model class name")

        # audit command
        audit = self.subparsers.add_parser(
            "audit-dump", help="Show what a principal can see"
        )
        audit.add_argument("--model", required=True, help="Model class name")
        audit.add_argument("--principal", required=True, help="Principal ID")
        audit.add_argument("--fields", help="Comma-separated fields to check")

    def run(self, args=None):
        """Execute CLI command."""
        parsed = self.parser.parse_args(args)

        if not parsed.command:
            self.parser.print_help()
            return

        if parsed.command == "who-can":
            self._cmd_who_can(parsed)
        elif parsed.command == "schema":
            self._cmd_schema(parsed)
        elif parsed.command == "audit-dump":
            self._cmd_audit(parsed)

    def _cmd_who_can(self, args):
        """Handle 'who-can' command."""
        print(f"Checking access: {args.action} on {args.model}.{args.field}")
        print("(Implement model registry to load actual schemas)")

    def _cmd_schema(self, args):
        """Handle 'schema' command."""
        print(f"Schema for {args.model}:")
        print("(Implement model registry to load actual schemas)")
        print(
            json.dumps(
                {
                    "fields": [
                        {"name": "id", "read": "public", "write": "public"},
                        {"name": "email", "read": "@owner_id", "write": "@owner_id"},
                        {"name": "ssn", "read": "deny", "write": "deny"},
                    ]
                },
                indent=2,
            )
        )

    def _cmd_audit(self, args):
        """Handle 'audit-dump' command."""
        print(f"Audit: What can {args.principal} see in {args.model}?")
        print("(Implement model registry to load actual schemas)")


def main():
    """Entry point."""
    cli = GeacCLI()
    cli.run()


if __name__ == "__main__":
    main()
