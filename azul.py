"""Convenience shim: `python azul.py <command>` (same as `python -m azul`)."""
from azul.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
