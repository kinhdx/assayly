"""Assayly: evidence-first audits for AI systems and AI-built software."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("assayly")
except PackageNotFoundError:  # running from a source tree without installation
    __version__ = "0.0.0"

__all__ = ["__version__"]
