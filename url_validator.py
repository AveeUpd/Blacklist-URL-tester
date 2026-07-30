import re
from urllib.parse import urlparse


POPULAR_BRANDS = [
    "paypal", "google", "facebook", "amazon", "apple",
    "microsoft", "netflix", "bankofamerica", "instagram", "whatsapp"
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "confirm",
    "account", "signin", "banking", "password", "webscr"
]

MAX_NORMAL_URL_LENGTH = 75    
MAX_NORMAL_SUBDOMAINS = 3       


def is_valid_format(url):
    
    try:
        parsed = urlparse(url)
        return bool(parsed.scheme and parsed.netloc)
    except Exception:
        return False

def has_safe_protocol(url):
    
    parsed = urlparse(url)
    return parsed.scheme.lower() in ("http", "https")


def is_ip_address(url):
    
    parsed = urlparse(url)
    domain = parsed.netloc.split(":")[0]  
    ipv4_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    return bool(re.match(ipv4_pattern, domain))


def has_at_symbol_trick(url):
    return "@" in url

def has_excessive_subdomains(url):
    
    parsed = urlparse(url)
    domain = parsed.netloc.split(":")[0]
    dot_count = domain.count(".")
    return dot_count > MAX_NORMAL_SUBDOMAINS


def is_abnormally_long(url):
    
    return len(url) > MAX_NORMAL_URL_LENGTH


def has_keyword_brand_mismatch(url):
   
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    full_url_lower = url.lower()

    mentions_brand = any(brand in full_url_lower for brand in POPULAR_BRANDS)
    mentions_keyword = any(keyword in full_url_lower for keyword in SUSPICIOUS_KEYWORDS)

    if mentions_brand and mentions_keyword:
        for brand in POPULAR_BRANDS:
            if brand in full_url_lower:
                if not re.search(rf"{brand}\.(com|net|org|co)$", domain):
                    return True
    return False

def levenshtein_distance(s1, s2):
  
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)

    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def is_likely_typosquat(url, distance_threshold=2):
    
    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]

    if domain.startswith("www."):
        domain = domain[4:]


    main_part = domain.split(".")[0]
    chunks = main_part.split("-")
    
    for chunk in chunks:
        if not chunk:
            continue
    for brand in POPULAR_BRANDS:
        if chunk == brand:
            continue  
        distance = levenshtein_distance(chunk, brand)
        if 0 < distance <= distance_threshold and len(chunk) >= len(brand) - 2:
            return True, brand
    return False, None


def validate_url(url):
   
    flags = []

    if not is_valid_format(url):
        return {
            "valid_structure": False,
            "flags": ["Malformed URL - could not be parsed"]
        }

    if not has_safe_protocol(url):
        flags.append("Unsafe or missing protocol (expected http/https)")

    if is_ip_address(url):
        flags.append("Domain is a raw IP address instead of a name")

    if has_at_symbol_trick(url):
        flags.append("Contains '@' symbol - possible redirect trick")

    if has_excessive_subdomains(url):
        flags.append("Excessive number of subdomains")

    if is_abnormally_long(url):
        flags.append(f"URL is abnormally long (> {MAX_NORMAL_URL_LENGTH} chars)")

    if has_keyword_brand_mismatch(url):
        flags.append("Mentions a known brand + suspicious keyword, but domain doesn't match brand")

    is_typo, matched_brand = is_likely_typosquat(url)
    if is_typo:
        flags.append(f"Domain looks like a typosquat of '{matched_brand}'")

    return {
        "valid_structure": len(flags) == 0,
        "flags": flags if flags else ["No structural issues found"]
    }

