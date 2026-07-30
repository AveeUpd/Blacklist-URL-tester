"""
blacklist_checker

Offline static blacklist checking module for a modular phishing
detection system. See checker.py for the public API (check_url).
"""

from .checker import check_url

__all__ = ["check_url"]
