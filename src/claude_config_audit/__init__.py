"""Zero-dependency static auditor for AI coding agent config files."""

from .cli import Finding, __version__, audit_directory, main

__all__ = ["Finding", "__version__", "audit_directory", "main"]
