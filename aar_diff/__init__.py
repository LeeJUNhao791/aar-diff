"""Four-dimensional static compatibility checker for Android AAR and APK archives."""

from .diff import compare_archives
from .errors import (
    EXIT_BREAKING,
    EXIT_COMPATIBLE,
    EXIT_INVALID,
    AarDiffError,
)

__version__ = "0.1.0-preview.1"

__all__ = [
    "AarDiffError",
    "EXIT_BREAKING",
    "EXIT_COMPATIBLE",
    "EXIT_INVALID",
    "__version__",
    "compare_archives",
]
