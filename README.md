
# PhishGuard — Suspicious URL Analyzer

PhishGuard is a Python-based cybersecurity project that analyzes URLs for common suspicious indicators that may be associated with phishing or brand impersonation.

## Features

- Analyzes URL hostname, subdomain, and registered domain
- Checks for possible typosquatting and brand impersonation
- Flags indicators such as non-HTTPS URLs, IP-address hosts, unusually long URLs, and `@` symbols
- Provides a Streamlit web interface
- Stores analysis history locally
- Exports analysis reports as CSV

## Technologies Used

- Python
- Streamlit
- Pandas
- tldextract
- `urllib.parse`

## Run Locally

1. Clone or download this repository.
2. Open a terminal in the project folder.
3. Create and activate a virtual environment.

   **Windows PowerShell:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

4. Install the required packages:
   ```powershell
   pip install streamlit pandas tldextract
   ```

5. Start the application:
   ```powershell
   python -m streamlit run app.py
   ```

6. Open the local URL shown in the terminal.

## Important Note

PhishGuard uses heuristic checks to identify potentially suspicious URL characteristics. Its results are indicators only—not proof that a URL is malicious or safe. Do not use it as the sole basis for security decisions, and avoid entering sensitive or private URLs.

## Limitations

- PhishGuard uses heuristic checks and does not verify a URL against live threat-intelligence databases.
- Results may include false positives or miss malicious URLs.
- A URL with no detected indicators is not guaranteed to be safe.
- PhishGuard does not visit or execute the submitted URL.
- Analysis results are intended as an educational aid, not a substitute for professional security tools.

## Project Files

- `app.py` — Streamlit user interface
- `url_analyzer.py` — URL analysis logic
- `test_url_analyzer.py` — automated tests
- `.gitignore` — excludes local environment and report files
## Screenshot

![PhishGuard dashboard](phishguard-screenshot.png)