"""Scan JSON/JSONL for values that silently lose data or break
stricter parsers."""

from .cli import Finding, scan_bytes, scan_file, scan_text

__version__ = "0.1.0"
__all__ = ["scan_text", "scan_bytes", "scan_file", "Finding",
           "__version__"]
