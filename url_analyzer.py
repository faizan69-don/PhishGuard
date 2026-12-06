from difflib import SequenceMatcher
from urllib.parse import urlparse
from datetime import datetime
from pathlib import Path
import csv
import ipaddress
import tldextract


PROTECTED_BRANDS = ["paypal", "google", "microsoft", "amazon"]


def detect_typosquatting(domain):
    """Flag domains that closely resemble a protected brand."""
    indicators = []
    domain = domain.lower()

    for brand in PROTECTED_BRANDS:
        similarity = SequenceMatcher(None, domain, brand).ratio()

        if domain != brand and similarity >= 0.75:
            indicators.append(f"Possible typosquatting of {brand}")

    return indicators


def analyze_url(url):
    indicators = []

    # Add a scheme if the user enters a domain without one.
    if "://" not in url:
        url = "https://" + url

    parsed_url = urlparse(url)
    hostname = parsed_url.hostname

    if not hostname:
        print("Could not extract a hostname. Please check the URL.")
        return ["Invalid URL or hostname"]

    hostname = hostname.lower()
    extracted = tldextract.extract(hostname)

    subdomain = extracted.subdomain.lower()
    domain = extracted.domain.lower()
    suffix = extracted.suffix.lower()

    registered_domain = f"{domain}.{suffix}" if suffix else domain

    print("\nDomain Analysis:")
    print(f"Hostname: {hostname}")
    print(f"Subdomain: {subdomain}")
    print(f"Registered domain: {registered_domain}")

    # Check HTTPS.
    if parsed_url.scheme.lower() != "https":
        indicators.append("URL does not use HTTPS")

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        indicators.append("URL uses an IP address instead of a domain name")
    except ValueError:
        pass

    # Check for typosquatting.
    indicators.extend(detect_typosquatting(domain))

    # Check for protected brand names in the subdomain or registered domain.
    for brand in PROTECTED_BRANDS:
        if brand in subdomain:
            indicators.append(
                f"Possible brand impersonation in subdomain: {brand}"
            )

        # Do not flag the exact brand domain, such as paypal.com.
        if brand in domain and domain != brand:
            indicators.append(
                f"Possible brand impersonation in registered domain: {brand}"
            )

    # Check for unusually long URLs.
    if len(url) > 100:
        indicators.append("Unusually long URL")

    # Check for an @ symbol, which can obscure the actual hostname.
    if "@" in url:
        indicators.append("URL contains an @ symbol")

    return indicators


def save_report(url, indicators):
    """Append the analysis result to a CSV report."""
    report_file = Path("analysis_report.csv")
    file_exists = report_file.exists()

    with report_file.open("a", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        if not file_exists or report_file.stat().st_size == 0:
            writer.writerow(["timestamp", "url", "suspicious_indicators"])

        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            url,
            "; ".join(indicators) if indicators else "None"
        ])

    print(f"\nReport saved to: {report_file.resolve()}")


if __name__ == "__main__":
    url = input("Enter a URL to analyze: ").strip()
    results = analyze_url(url)

    if results:
        print("\nSuspicious indicators detected:")
        for result in results:
            print(f"- {result}")
    else:
        print("\nNo suspicious indicators detected.")

    save_report(url, results)