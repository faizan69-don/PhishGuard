import csv
import ipaddress
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import unquote, urlsplit

import tldextract


REPORT_FILE = Path(__file__).with_name("analysis_report.csv")

# Brands and related services to check for possible impersonation.
PROTECTED_BRANDS = {
    "paypal": {"paypal"},
    "google": {"google", "gmail", "youtube"},
    "microsoft": {"microsoft", "outlook", "office", "live"},
    "amazon": {"amazon"},
    "apple": {"apple", "icloud"},
    "facebook": {"facebook", "instagram", "meta"},
    "netflix": {"netflix"},
}

# Common visual substitutions used in lookalike domains.
CONFUSABLES = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
})


def normalize_lookalikes(value: str) -> str:
    """Normalize common visual substitutions for comparison."""
    value = value.lower().translate(CONFUSABLES)
    return value.replace("rn", "m")


def get_hostname(url: str) -> str:
    """Extract the hostname, accepting URLs with or without a scheme."""
    candidate = (url or "").strip()

    if not candidate:
        return ""

    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        return (urlsplit(candidate).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def get_registered_domain(hostname: str) -> str:
    """Return the registered domain, such as example.co.uk."""
    if not hostname:
        return ""

    if is_ip_address(hostname):
        return hostname

    extracted = tldextract.extract(hostname)

    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}".lower()

    return hostname


def get_brand_names():
    """Yield each protected brand and its known names."""
    for brand, names in PROTECTED_BRANDS.items():
        yield brand.lower(), names | {brand.lower()}


def find_brand_lookalike(label: str, brand_names: set[str]) -> str | None:
    """Return a protected brand that a hostname label resembles."""
    normalized_label = normalize_lookalikes(label)

    for brand_name in brand_names:
        normalized_brand = normalize_lookalikes(brand_name)

        # Exact match after normalizing substitutions, e.g. y0utube -> youtube.
        if (
            normalized_label == normalized_brand
            and label.lower() != brand_name.lower()
        ):
            return brand_name

        # Skip substring-only pairs, such as cloud / icloud.
        # These are too likely to create false positives.
        if (
            normalized_label in normalized_brand
            or normalized_brand in normalized_label
        ):
            continue

        # Close misspellings, such as paypa1 -> paypal.
        if len(normalized_label) >= 5 and len(normalized_brand) >= 5:
            similarity = SequenceMatcher(
                None,
                normalized_label,
                normalized_brand,
            ).ratio()

            if similarity >= 0.82 and normalized_label != normalized_brand:
                return brand_name

    return None


def analyze_url(url: str) -> list[str]:
    """
    Analyze a URL using local heuristic checks.

    Returns a list of risk indicators.
    An empty list means no configured indicator matched. It does NOT
    mean the URL is verified safe.
    """
    indicators = []
    original_url = (url or "").strip()

    if not original_url:
        return ["No URL was provided."]

    candidate = original_url

    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return ["URL could not be parsed; it may contain malformed syntax."]

    if not hostname:
        return ["No valid hostname could be extracted from the URL."]

    # Scheme and URL structure checks.
    if parsed.scheme.lower() != "https":
        indicators.append("URL does not use HTTPS.")

    if len(original_url) > 100:
        indicators.append("URL is a long URL and may be difficult to inspect.")

    if "@" in parsed.netloc:
        indicators.append(
            "URL contains an @ symbol, which can obscure the actual hostname."
        )

    if "%" in parsed.netloc:
        indicators.append("Hostname contains percent-encoding.")

    # IP-address URLs.
    if is_ip_address(hostname):
        indicators.append("URL uses an IP address instead of a domain name.")
        return list(dict.fromkeys(indicators))

    labels = [label for label in hostname.split(".") if label]
    registered_domain = get_registered_domain(hostname)
    registered_label = (
        registered_domain.split(".")[0].lower()
        if registered_domain
        else ""
    )

    # Internationalized domain names may contain visually similar characters.
    if any(label.startswith("xn--") for label in labels):
        indicators.append(
            "Hostname contains Punycode; inspect for possible Unicode "
            "lookalike characters."
        )

    # Check every hostname label, including subdomains.
    for brand, brand_names in get_brand_names():
        for label in labels:
            # Brand appears in a subdomain while the registered domain is different.
            if label in brand_names and registered_label not in brand_names:
                indicators.append(
                    f"Possible brand impersonation: protected brand '{brand}' "
                    f"appears in a subdomain."
                )
                break

            # Brand is embedded in a longer registered-domain label,
            # e.g. paypal-security.com.
            if label == registered_label:
                for brand_name in brand_names:
                    if brand_name in label and label != brand_name:
                        indicators.append(
                            f"Possible brand impersonation: registered domain "
                            f"'{registered_domain}' contains protected brand "
                            f"'{brand_name}'."
                        )
                        break

            # Detect substitutions and close misspellings in hostname labels.
            lookalike = find_brand_lookalike(label, brand_names)

            if lookalike:
                indicators.append(
                    f"Possible typosquatting: hostname label '{label}' "
                    f"resembles protected brand '{lookalike}'."
                )
                break

    # Check the registered domain itself for brand lookalikes.
    for brand, brand_names in get_brand_names():
        for brand_name in brand_names:
            normalized_domain = normalize_lookalikes(registered_label)
            normalized_brand = normalize_lookalikes(brand_name)

            # Exact match after normalizing substitutions.
            if (
                normalized_domain == normalized_brand
                and registered_label != brand_name
            ):
                indicators.append(
                    f"Possible typosquatting: registered domain "
                    f"'{registered_domain}' resembles protected brand "
                    f"'{brand_name}'."
                )
                break

            # Avoid substring-only false positives, e.g. cloud / icloud.
            if (
                normalized_domain in normalized_brand
                or normalized_brand in normalized_domain
            ):
                continue

            if len(normalized_domain) >= 5 and len(normalized_brand) >= 5:
                similarity = SequenceMatcher(
                    None,
                    normalized_domain,
                    normalized_brand,
                ).ratio()

                if (
                    similarity >= 0.82
                    and normalized_domain != normalized_brand
                ):
                    indicators.append(
                        f"Possible typosquatting: registered domain "
                        f"'{registered_domain}' closely resembles protected "
                        f"brand '{brand_name}'."
                    )
                    break

    # Check for repeatedly encoded URL content.
    decoded_url = unquote(original_url)

    if decoded_url != original_url and "%" in decoded_url:
        indicators.append("URL contains repeatedly encoded characters.")

    # Remove duplicate messages while preserving order.
    return list(dict.fromkeys(indicators))


def save_report(url: str, indicators: list[str]) -> None:
    """Append a URL analysis result to the local CSV report."""
    file_exists = REPORT_FILE.exists()

    with REPORT_FILE.open("a", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)

        if not file_exists:
            writer.writerow(["timestamp", "url", "indicators"])

        writer.writerow([
            datetime.now(timezone.utc).isoformat(),
            url,
            " | ".join(indicators) if indicators else "No indicators detected",
        ])