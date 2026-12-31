# BirthWatch

**Paste any link, and BirthWatch tells you what the site wants from you before you open it.**

- **Live website:** https://birthwatch.vercel.app
- **Harmless fake login demo (SUSPICIOUS):** https://birthwatch.vercel.app/demo/fake-bank-kyc-verify
- **Clean informational demo:** https://birthwatch.vercel.app/demo/public-library-info
- **On-site README (corner link):** https://birthwatch.vercel.app/readme
- **GitHub repository:** https://github.com/SymbioteX01/birthwatch

BirthWatch is a **100% Python** safe link inspector that opens URLs in isolation (never on your device) and translates technical signals into plain-language guidance — then stamps the case file **`SUSPICIOUS`**, **`NEEDS REVIEW`**, or **`APPROVED`**.

## What the Report Shows

| Report section | Example |
| --- | --- |
| What is this site? | "Looks like a bank KYC or login verification page" |
| What does it ask for? | Password, OTP / verification code, card number, CVV |
| Where does it send you? | Every redirect hop, final URL, and HTTP downgrade flags |
| Who is behind it? | Domain registration age (RDAP) and TLS certificate status |
| Is it known to be bad? | Google Safe Browsing and URLhaus check results |
| What should you do? | "Don't enter your password, OTP, or card number here." |

## Strict Verdict Rules

- **`SUSPICIOUS`** — threat-list match or one or more strong warning signs.
- **`NEEDS REVIEW`** — weak warning signs or any failed, blocked, or unavailable check.
- **`APPROVED`** — only when all checks complete with zero warning signs, always shown with: *"Passed our checks, not a guarantee of safety."*

## Safety Architecture

- **Fetch safety (`birthwatch/safety/`)**: allows only `http`/`https` on ports `80`/`443`; blocks `localhost`, private ranges, link-local, CGNAT, documentation/multicast/reserved ranges, IPv4-mapped/transition IPv6, IPv6 zone IDs, obfuscated IPv4 (octal/hex/decimal/shortened), fullwidth Unicode spoofing, and cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`) before connecting and on every redirect hop.
- **DNS pinning & proxy (`birthwatch/inspector/pinned_proxy.py`)**: dials validated IPs directly with strict TLS verification (`CERT_REQUIRED` + SNI), preventing DNS rebinding even inside Chromium.
- **Hardened browser isolation (`birthwatch/inspector/browser_inspector.py`)**: fresh disposable context with `accept_downloads=False`, `service_workers="block"`, `permissions=[]`, `GET`/`HEAD` only (never types into or submits forms), download/dialog/popup blocking, request/size/time limits, and read-only DOM extraction.
- **Untrusted text handling**: all page text is stripped of control/bidi/zero-width spoofing characters and tagged strictly as untrusted data — never treated as instructions.
- **Disposable Docker worker (`Dockerfile.worker` + `container_runner.py`)**: runs each inspection inside a fresh `--rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=256 --memory=1024m --cpus=1.0` non-root container when Docker is available (`BIRTHWATCH_INSPECTOR_MODE=auto|docker|local`).

## Harmless Judge Demo

Use the built-in harmless fictional fixture hosted at `/demo/fake-bank-kyc-verify` to get a reliable **`SUSPICIOUS`** result in front of judges without opening a real scam. Form submission is disabled and the page is clearly marked as a test fixture.

A clean informational sample page is hosted at `/demo/public-library-info`.

## Local Setup & Tests

```bash
pip install -r requirements.txt
playwright install chromium

# Run full pytest suite (fetch safety, proxy, checks, analyzer, API)
python -m pytest -v

# Check a URL from the CLI
python -m birthwatch.safety.cli https://example.com/

# Start the BirthWatch web desk
uvicorn birthwatch.web.app:app --reload
```

### Build the Disposable Docker Worker

```bash
docker build -f Dockerfile.worker -t birthwatch-worker:latest .
BIRTHWATCH_INSPECTOR_MODE=docker uvicorn birthwatch.web.app:app
```

## Optional Threat-List API Keys

Without keys, BirthWatch honestly marks unconfigured providers as **unavailable** and returns **`NEEDS REVIEW`** instead of faking an **`APPROVED`** stamp.

- `GOOGLE_SAFE_BROWSING_API_KEY` — enables Google Safe Browsing v4 checks
- `URLHAUS_AUTH_KEY` — enables abuse.ch URLhaus API checks (if required by your tier)

## Deployment (Vercel Container Image)

`Dockerfile.vercel` deploys the Python FastAPI server + Playwright Chromium as a stateless container-image Function on Vercel listening on `$PORT` (configured to `8080` for non-root execution).

- **Production URL:** https://birthwatch.vercel.app
- **Source repository:** https://github.com/SymbioteX01/birthwatch
- **In-app README:** small `README` badge in the top-right corner of the desk UI (opens `/readme`, raw Markdown at `/README.md`)

## Project Structure

- `birthwatch/safety/` — URL, IP, redirect, download, timeout, size, and untrusted text guards
- `birthwatch/inspector/` — pinned forward proxy, Playwright inspector, worker CLI, hardened Docker runner
- `birthwatch/checks/` — RDAP domain age, TLS certificate inspector, Google Safe Browsing & URLhaus clients
- `birthwatch/report/` — plain-language analyzer, verdict engine, and inspection pipeline
- `birthwatch/web/` — FastAPI server, stamp desk UI (`birthwatch-stamp-ui.html` design), demo pages, corner README viewer
- `tests/` — pytest test suite
