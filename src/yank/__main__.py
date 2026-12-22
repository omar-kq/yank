"""Module entrypoint allowing ``python -m yank`` and ``py -m yank`` execution."""

from __future__ import annotations

from yank.cli import app

if __name__ == "__main__":
    app()
