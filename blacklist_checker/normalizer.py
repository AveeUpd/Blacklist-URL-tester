"""
normalizer.py

Utilities for normalizing URLs and domain strings so that blacklist
entries and incoming URLs can be compared consistently.

All normalization is deterministic and side-effect free.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# A conservative check for "does this look like a real hostname":
# letters/digits/hyphens in each label, labels separated by dots, no
# whitespace or other stray characters. Rejects things like
# "not a url" or "a b.com" that urlparse would otherwise accept as a
# netloc without complaint.
_VALID_HOSTNAME_RE = re.compile(
    r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)


def normalize_domain(raw: str) -> str | None:
    """
    Normalize a raw domain or URL-like string into a bare hostname.

    Normalization steps:
        - strip surrounding whitespace
        - remove a leading protocol/scheme (http://, https://, ftp://, etc.)
        - remove a leading "www."
        - drop any path, query string, or URL fragment
        - drop a trailing port number (e.g. ":8080")
        - drop a trailing dot (FQDN notation) and trailing slash
        - lowercase the result

    Args:
        raw: The raw domain or URL string to normalize.

    Returns:
        The normalized hostname, or None if `raw` does not contain a
        usable hostname (e.g. empty string, whitespace-only, or a
        string with no valid host component).
    """
    if not raw or not raw.strip():
        return None

    candidate = raw.strip().lower()

    # Ensure urlparse treats the string as having a network location by
    # adding a scheme if one isn't already present. This lets us reuse
    # urlparse's host-extraction logic for bare domains like
    # "badsite.com" as well as full URLs like "https://badsite.com/x".
    if "://" not in candidate:
        candidate = f"//{candidate}"
        parsed = urlparse(candidate, scheme="http")
    else:
        parsed = urlparse(candidate)

    host = parsed.hostname  # already lowercased, strips port and userinfo

    if not host:
        return None

    # Strip a leading "www."
    if host.startswith("www."):
        host = host[4:]

    # Strip a trailing dot used in fully-qualified domain names.
    host = host.rstrip(".")

    if not host or not _VALID_HOSTNAME_RE.match(host):
        return None

    return host


def normalize_url(raw: str) -> str | None:
    """
    Normalize an incoming URL down to its bare hostname for lookup
    purposes. This is a thin, explicit wrapper around
    :func:`normalize_domain` intended to make call sites self-documenting
    (i.e. distinguishing "normalize a blacklist entry" from "normalize
    a URL being checked").

    Args:
        raw: The raw URL string supplied by the caller.

    Returns:
        The normalized hostname, or None if no valid hostname could be
        extracted.
    """
    return normalize_domain(raw)


def is_subdomain_of(host: str, parent_domain: str) -> bool:
    """
    Determine whether `host` is equal to `parent_domain` or is a
    subdomain of it.

    Examples:
        is_subdomain_of("login.badsite.com", "badsite.com") -> True
        is_subdomain_of("badsite.com", "badsite.com")       -> True
        is_subdomain_of("notbadsite.com", "badsite.com")    -> False

    Args:
        host: The normalized hostname being checked.
        parent_domain: The normalized domain to check against.

    Returns:
        True if `host` matches or is a subdomain of `parent_domain`.
    """
    if not host or not parent_domain:
        return False

    if host == parent_domain:
        return True

    return host.endswith(f".{parent_domain}")
