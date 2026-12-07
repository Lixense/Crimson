"""CLI entry point for ``crimsonbrowser`` (delegates to ``crimson.__main__:cli``)."""

from crimson.__main__ import cli

__all__ = ["cli"]

if __name__ == "__main__":
    cli()
