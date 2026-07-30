"""
loader.py

Responsible for reading local blacklist source files (TXT, CSV, and
hosts-file formats) and turning them into a normalized, deduplicated
in-memory mapping of domain -> source name.

This module does not perform any network access. It assumes the
blacklist files already exist on disk.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from .normalizer import normalize_domain
from .utils import BlacklistLoadError, is_comment_or_blank

# File extensions treated as plain-text, one-entry-per-line blacklists.
_TXT_EXTENSIONS = {".txt", ".list"}

# File extensions treated as CSV blacklists.
_CSV_EXTENSIONS = {".csv"}

# Hosts-file style blacklists (e.g. "0.0.0.0 badsite.com").
_HOSTS_FILENAMES = {"hosts"}
_HOSTS_EXTENSIONS = {".hosts"}


@dataclass(frozen=True)
class BlacklistSource:
    """
    Describes a single blacklist source to load.

    Attributes:
        name: A short human-readable label for this source
            (e.g. "OpenPhish"). Included in match results.
        path: Directory containing the source's blacklist file(s).
        csv_column: For CSV files, the column index (0-based) that
            contains the domain/URL. Ignored for non-CSV files.
    """

    name: str
    path: Path
    csv_column: int = 0


def _parse_txt_file(path: Path) -> set[str]:
    """Parse a plain-text, one-entry-per-line blacklist file."""
    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if is_comment_or_blank(line):
                continue
            normalized = normalize_domain(line.strip())
            if normalized:
                domains.add(normalized)
    return domains


def _parse_csv_file(path: Path, column: int) -> set[str]:
    """Parse a CSV blacklist file, extracting domains from `column`."""
    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="ignore", newline="") as handle:
        reader = csv.reader(handle)
        for row in reader:
            if not row or is_comment_or_blank(row[0]):
                continue
            if column >= len(row):
                continue
            normalized = normalize_domain(row[column].strip())
            if normalized:
                domains.add(normalized)
    return domains


def _parse_hosts_file(path: Path) -> set[str]:
    """
    Parse a hosts-file style blacklist, e.g.:

        0.0.0.0 badsite.com
        127.0.0.1 phishy.example.com  # comment

    The IP/redirect target (first column) is ignored; every remaining
    whitespace-separated token on the line is treated as a domain.
    """
    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if is_comment_or_blank(line):
                continue
            # Strip inline comments.
            line = line.split("#", 1)[0]
            tokens = line.split()
            if len(tokens) < 2:
                continue
            for token in tokens[1:]:
                normalized = normalize_domain(token.strip())
                if normalized:
                    domains.add(normalized)
    return domains


def _classify_and_parse(path: Path, csv_column: int) -> set[str]:
    """
    Choose the correct parser for `path` based on its filename/extension
    and return the set of normalized domains found in it.

    Raises:
        BlacklistLoadError: if the file format is unsupported or the
            file cannot be read.
    """
    suffix = path.suffix.lower()
    filename = path.name.lower()

    try:
        if filename in _HOSTS_FILENAMES or suffix in _HOSTS_EXTENSIONS:
            return _parse_hosts_file(path)
        if suffix in _CSV_EXTENSIONS:
            return _parse_csv_file(path, csv_column)
        if suffix in _TXT_EXTENSIONS:
            return _parse_txt_file(path)
    except OSError as exc:
        raise BlacklistLoadError(f"Could not read blacklist file '{path}': {exc}") from exc
    except csv.Error as exc:
        raise BlacklistLoadError(f"Corrupted CSV blacklist file '{path}': {exc}") from exc

    raise BlacklistLoadError(
        f"Unsupported blacklist file format for '{path}' "
        f"(supported: .txt, .list, .csv, .hosts, or a file named 'hosts')"
    )


def load_sources(sources: list[BlacklistSource]) -> dict[str, str]:
    """
    Load one or more blacklist sources into a single normalized mapping.

    Each source's directory is scanned (non-recursively) for files with
    a supported extension. Missing directories or files are skipped
    gracefully rather than raising, since offline blacklist coverage is
    best-effort; individually corrupted files raise a
    :class:`BlacklistLoadError` that callers may choose to catch and log.

    Args:
        sources: List of BlacklistSource descriptors to load.

    Returns:
        A dict mapping normalized domain -> source name. If a domain
        appears in multiple sources, the first source encountered wins.
    """
    domain_to_source: dict[str, str] = {}

    for source in sources:
        if not source.path.exists() or not source.path.is_dir():
            continue

        for file_path in sorted(source.path.iterdir()):
            if not file_path.is_file():
                continue

            suffix = file_path.suffix.lower()
            filename = file_path.name.lower()
            is_supported = (
                suffix in _TXT_EXTENSIONS
                or suffix in _CSV_EXTENSIONS
                or suffix in _HOSTS_EXTENSIONS
                or filename in _HOSTS_FILENAMES
            )
            if not is_supported:
                continue

            domains = _classify_and_parse(file_path, source.csv_column)
            for domain in domains:
                domain_to_source.setdefault(domain, source.name)

    return domain_to_source
