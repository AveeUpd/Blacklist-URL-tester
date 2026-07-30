"""
utils.py

Small shared helpers used across the blacklist_checker package.
"""

from __future__ import annotations


class BlacklistLoadError(Exception):
    """Raised when a blacklist source file cannot be read or parsed."""


def is_comment_or_blank(line: str) -> bool:
    """
    Determine whether a line from a blacklist file should be ignored,
    i.e. it is blank or a comment.

    Recognized comment prefixes: "#", ";", "//"

    Args:
        line: A single line of text from a blacklist file.

    Returns:
        True if the line should be skipped.
    """
    stripped = line.strip()
    if not stripped:
        return True
    return stripped.startswith(("#", ";", "//"))
