"""Artifact-root provider shim."""

from pathlib import Path
import sys

SRC = Path(__file__).resolve().parent / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aitw_guard.provider import DEPLOYMENT, Provider as Deployment

__all__ = ["DEPLOYMENT", "Deployment"]
