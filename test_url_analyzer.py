import unittest
from contextlib import redirect_stdout
from io import StringIO

from url_analyzer import analyze_url


class TestURLAnalyzer(unittest.TestCase):
    def check_url(self, url):
        # Suppress the analyzer's printed report during testing.
        with redirect_stdout(StringIO()):
            return analyze_url(url)

    def test_legitimate_paypal(self):
        self.assertEqual(self.check_url("https://paypal.com"), [])

    def test_legitimate_www_paypal(self):
        self.assertEqual(self.check_url("https://www.paypal.com"), [])

    def test_typosquatting(self):
        results = self.check_url("https://paypa1.com")
        self.assertTrue(any("typosquatting" in item for item in results))

    def test_brand_in_registered_domain(self):
        results = self.check_url("https://paypal-security.com")
        self.assertTrue(any("brand impersonation" in item for item in results))

    def test_brand_in_subdomain(self):
        results = self.check_url("https://paypal.com.example.org")
        self.assertTrue(any("subdomain" in item for item in results))

    def test_at_symbol(self):
        results = self.check_url("https://paypal.com@evil.example")
        self.assertTrue(any("@ symbol" in item for item in results))

    def test_http_ip_address(self):
        results = self.check_url("http://192.0.2.10/login")
        self.assertTrue(any("HTTPS" in item for item in results))
        self.assertTrue(any("IP address" in item for item in results))

    def test_long_url(self):
        url = (
            "https://example.com/login?redirect=account&session=abcdef1234567890"
            "&tracking=long-test-parameter-for-url-length-check"
        )
        results = self.check_url(url)
        self.assertTrue(any("long URL" in item for item in results))

    def test_normal_example_domain(self):
        self.assertEqual(self.check_url("https://example.com"), [])


if __name__ == "__main__":
    unittest.main()