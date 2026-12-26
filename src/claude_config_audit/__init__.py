"""Zero-dependency static auditor for AI coding agent config files."""

from .cli import Finding, ScanError, UPSTREAM_SOURCE, __version__, audit_directory, main

__all__ = ["Finding", "ScanError", "UPSTREAM_SOURCE", "__version__", "audit_directory", "main"]
