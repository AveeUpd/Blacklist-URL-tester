"""
checker.py

Public entry point for the Offline Static Blacklist Checker module.

Usage:
    from blacklist_checker.checker import check_url

    result = check_url("https://example.com")

The blacklist data is loaded from disk once (on first use) and cached
in memory for the lifetime of the process. Loading is thread-safe.
"""

from __future__ import annotations

import threading
from pathlib import Path

from .loader import BlacklistSource, load_sources
from .normalizer import is_subdomain_of, normalize_url
from .utils import BlacklistLoadError

# Directory that contains this package; feed directories are resolved
# relative to it so the module works regardless of the caller's cwd.
_PACKAGE_DIR = Path(__file__).resolve().parent
_FEEDS_DIR = _PACKAGE_DIR / "feeds"

# Default set of offline sources. Callers who need different paths can
# use `configure_sources()` before the first call to `check_url()`.
_DEFAULT_SOURCES = [
    BlacklistSource(name="OpenPhish", path=_FEEDS_DIR / "openphish"),
    BlacklistSource(name="Phishing.Database", path=_FEEDS_DIR / "phishing_database"),
    BlacklistSource(name="UltimateHostsBlacklist", path=_FEEDS_DIR / "ultimate_hosts"),
]

# Module-level cache state, protected by _cache_lock.
_cache_lock = threading.Lock()
_domain_to_source: dict[str, str] | None = None
_configured_sources: list[BlacklistSource] = list(_DEFAULT_SOURCES)
_load_error: str | None = None


def configure_sources(sources: list[BlacklistSource]) -> None:
    """
    Override the default blacklist sources and invalidate the current
    cache so the next call to `check_url()` reloads from the new
    locations.

    This is intended for integration/testing scenarios (e.g. pointing
    at a temporary directory of fixture files) and should generally be
    called once, before the first `check_url()` call.

    Args:
        sources: The list of BlacklistSource descriptors to use.
    """
    global _configured_sources, _domain_to_source, _load_error
    with _cache_lock:
        _configured_sources = list(sources)
        _domain_to_source = None
        _load_error = None


def _get_blacklist() -> tuple[dict[str, str] | None, str | None]:
    """
    Return the cached domain->source mapping, loading it on first use.

    Uses double-checked locking so repeated calls after the first
    successful load do not pay any lock-acquisition cost beyond a
    simple None check... actually we still acquire the lock for
    safety/simplicity; the load itself only happens once.

    Returns:
        A tuple of (mapping, error_message). Exactly one of the two
        will be non-None: if loading failed, mapping is None and
        error_message describes why; otherwise mapping is the loaded
        dict (possibly empty) and error_message is None.
    """
    global _domain_to_source, _load_error

    if _domain_to_source is not None or _load_error is not None:
        return _domain_to_source, _load_error

    with _cache_lock:
        if _domain_to_source is not None or _load_error is not None:
            return _domain_to_source, _load_error

        try:
            _domain_to_source = load_sources(_configured_sources)
        except BlacklistLoadError as exc:
            _load_error = str(exc)

        return _domain_to_source, _load_error


def _find_match(host: str, blacklist: dict[str, str]) -> tuple[str, str] | None:
    """
    Search the blacklist for an exact or parent-domain match for `host`.

    Args:
        host: Normalized hostname to look up.
        blacklist: Mapping of normalized domain -> source name.

    Returns:
        A (matched_domain, source) tuple if found, otherwise None.
    """
    # Fast path: exact match, O(1).
    if host in blacklist:
        return host, blacklist[host]

    # Parent-domain match: walk up the label hierarchy
    # (login.badsite.com -> badsite.com -> com) checking each ancestor.
    # This is O(number of labels in host), not O(size of blacklist).
    labels = host.split(".")
    for i in range(1, len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in blacklist and is_subdomain_of(host, candidate):
            return candidate, blacklist[candidate]

    return None


def check_url(url: str) -> dict:
    """
    Check whether a URL (or bare domain) appears in the offline
    phishing blacklists.

    Args:
        url: The URL or domain to check, e.g. "https://badsite.com/login"
            or "badsite.com".

    Returns:
        A JSON-serializable dict with one of the following shapes:

        Match:
            {
                "blacklisted": True,
                "matched_domain": "badsite.com",
                "source": "OpenPhish",
                "reason": "Domain found in offline blacklist"
            }

        No match:
            {
                "blacklisted": False,
                "matched_domain": None,
                "source": None,
                "reason": "No blacklist match found"
            }

        Invalid input:
            {
                "blacklisted": False,
                "error": "Invalid URL"
            }

        Blacklist unavailable (e.g. corrupted source file):
            {
                "blacklisted": False,
                "error": "Blacklist unavailable: <details>"
            }
    """
    if not isinstance(url, str) or not url.strip():
        return {"blacklisted": False, "error": "Invalid URL"}

    host = normalize_url(url)
    if not host:
        return {"blacklisted": False, "error": "Invalid URL"}

    blacklist, load_error = _get_blacklist()
    if load_error is not None:
        return {"blacklisted": False, "error": f"Blacklist unavailable: {load_error}"}

    assert blacklist is not None  # for type checkers; guaranteed by _get_blacklist contract

    match = _find_match(host, blacklist)
    if match is None:
        return {
            "blacklisted": False,
            "matched_domain": None,
            "source": None,
            "reason": "No blacklist match found",
        }

    matched_domain, source = match
    return {
        "blacklisted": True,
        "matched_domain": matched_domain,
        "source": source,
        "reason": "Domain found in offline blacklist",
    }
