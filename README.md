# BirthWatch

> **Paste any link, and BirthWatch tells you what the site wants from you before you open it.**

![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?logo=fastapi&logoColor=white)
![Playwright](https://img.shields.io/badge/Playwright-Isolated_Chromium-2EAD33?logo=playwright&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Non--Root_Container-2496ED?logo=docker&logoColor=white)
![Deployed on Vercel](https://img.shields.io/badge/Vercel-Live-000000?logo=vercel&logoColor=white)

## Live Links

| Resource | Link |
| --- | --- |
| **Live App (Inspection Desk)** | https://birthwatch.vercel.app |
| **Harmless Fake Login Demo (`SUSPICIOUS`)** | https://birthwatch.vercel.app/demo/fake-bank-kyc-verify |
| **Clean Informational Demo** | https://birthwatch.vercel.app/demo/public-library-info |
| **In-App README (corner badge)** | https://birthwatch.vercel.app/readme |
| **Raw Markdown README** | https://birthwatch.vercel.app/README.md |
| **API Health Endpoint** | https://birthwatch.vercel.app/api/health |
| **Source Code (GitHub)** | https://github.com/SymbioteX01/birthwatch |

## Why BirthWatch?

Link scanners such as VirusTotal and urlscan.io already exist — and output walls of technical indicators. **BirthWatch is built for ordinary people**: it opens a link on an isolated server (never on your device), reads what the page is actually asking for in plain language, shows a read-only screenshot preview, and stamps the case file with one clear verdict.

## How It Works

```mermaid
flowchart LR
  U["User pastes URL"] --> S["Fetch Safety Gate\n(scheme, port, IP, metadata, DNS)"]
  S -->|"Blocked"| B["Safe Refusal Report\n(NEEDS REVIEW)"]
  S -->|"Allowed (pinned IP)"| P["Isolated Playwright + Pinned Proxy\n(read-only, no downloads, no submits)"]
  P --> C1["RDAP Domain Age"]
  P --> C2["TLS Certificate"]
  P --> C3["Google Safe Browsing + URLhaus"]
  C1 --> A["Plain-Language Analyzer\n& Verdict Engine"]
  C2 --> A
  C3 --> A
  A --> V["Case File + Screenshot +\nSUSPICIOUS / NEEDS REVIEW / APPROVED"]
```

## Report Sections

| Report section | What it explains |
| --- | --- |
| **What is this site?** | Plain-language classification (e.g., *"Looks like a bank KYC or login verification page."*) |
| **What does it ask for?** | Password, OTP / verification code, card number, CVV, bank/UPI details, government ID, crypto seed phrase, login ID, contact info |
| **Where does it send you?** | Every HTTP and JS/meta redirect hop, final URL, and HTTPS → HTTP downgrade flags |
| **Who is behind it?** | Domain registration age via RDAP (parent-domain aware for shared hosts like `*.vercel.app`) and TLS certificate issuer/expiry |
| **Is it known to be bad?** | Google Safe Browsing v4 and abuse.ch URLhaus match results (or honest `unavailable` status when keys aren't set) |
| **What should you do?** | Tailored, plain-language action advice (e.g., *"Don't enter your card number or cvv, otp / verification code, password here."*) |

## Strict Verdict Rules

- **`SUSPICIOUS`** — threat-list match or one or more strong warning signs (e.g. bank/KYC lure + urgent language, crypto seed request, multiple high-risk credential/payment fields, invalid TLS cert on a login page, automatic download lure).
- **`NEEDS REVIEW`** — weak warning signs (e.g. new domain, plain HTTP, cross-domain redirects, URL shortener) **or** any failed, blocked, or unavailable check.
- **`APPROVED`** — **only** when every check completes cleanly with zero warning signs, always shown with: *"Passed our checks, not a guarantee of safety."*

## Safety Guarantees

- **Strict URL & SSRF blocking (`birthwatch/safety/`)**: allows only `http` and `https` on ports `80` and `443`. Rejects `file:`, `javascript:`, `data:`, `ftp:`, control characters, authority backslashes, embedded credentials (`user:pass@host`), non-standard ports, `localhost`, private networks (`10/8`, `172.16/12`, `192.168/16`), CGNAT, link-local, documentation/multicast/reserved ranges, IPv4-mapped/transition IPv6, IPv6 zone IDs, obfuscated IPv4 (`0177.0.0.1`, `0x7f000001`, `2130706433`, `127.1`), fullwidth Unicode spoofing, and cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`).
- **DNS pinning across both Python & Chromium (`pinned_proxy.py`)**: resolves all A/AAAA records once, fails closed if **any** record is private, and dials the pre-validated IP directly with strict TLS (`CERT_REQUIRED` + SNI) — stopping DNS rebinding TOCTOU attacks.
- **Hardened browser isolation (`browser_inspector.py`)**: fresh disposable context with `accept_downloads=False`, `service_workers="block"`, `permissions=[]`, `ignore_https_errors=False`, popups closed, dialogs dismissed, `GET`/`HEAD` only (never types into or submits forms), request/time/size caps, and read-only DOM extraction.
- **Download & size protection**: blocks `Content-Disposition: attachment`, binary/executable/archive/document MIME types, and dangerous extensions before buffering bytes; enforces per-request timeouts, total deadlines, and streaming byte caps.
- **Prompt-injection resistance**: all text read from inspected pages is stripped of control/bidi/zero-width spoofing characters, tagged strictly as `untrusted_page_data`, and never treated as instructions.
- **Disposable non-root Docker worker (`Dockerfile.worker` & `container_runner.py`)**: runs each inspection inside a fresh `--rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=256 --memory=1024m --cpus=1.0 --ipc=private` container when Docker is running (`BIRTHWATCH_INSPECTOR_MODE=auto|docker|local`).

## Safe Demo for Judges

Do **not** open a real phishing site in front of judges. Paste BirthWatch's built-in harmless fictional fixture instead:

- **Fake bank KYC demo:** https://birthwatch.vercel.app/demo/fake-bank-kyc-verify  
  Clearly marked as a harmless demo fixture, `noindex,nofollow`, form submission disabled. Naturally triggers **`SUSPICIOUS`** with a real Playwright screenshot and detected `Card number or CVV`, `OTP / verification code`, `Password`, and `Username or account ID` fields.
- **Clean sample page:** https://birthwatch.vercel.app/demo/public-library-info  
  Plain neighborhood library hours page with zero forms or tracking.
- **Blocked SSRF test:** paste `http://127.0.0.1/` or `http://169.254.169.254/latest/meta-data/` to see BirthWatch refuse the connection before dialing.

## API Reference

### `POST /api/inspect`

```bash
curl -X POST https://birthwatch.vercel.app/api/inspect \
  -H "Content-Type: application/json" \
  -d '{"url": "https://birthwatch.vercel.app/demo/fake-bank-kyc-verify"}'
```

Returns JSON containing `verdict`, `verdict_color`, `verdict_note`, `isolation_mode`, `sections`, `sensitive_fields`, `redirects`, `domain_age`, `certificate`, `threat_lists`, `strong_signs`, `weak_signs`, `incomplete_checks`, `check_statuses`, and `screenshot_data_url` (PNG data URL).

### `GET /api/health`

Reports server status, active isolation mode, configured threat-list flags (never secrets), and frozen safety policy limits.

## Local Setup & Testing

```bash
git clone https://github.com/SymbioteX01/birthwatch.git
cd birthwatch

pip install -r requirements.txt
playwright install chromium

# Run full pytest suite (safety, proxy, redirects, checks, analyzer, API)
python -m pytest -v

# Check a single URL from the CLI
python -m birthwatch.safety.cli https://example.com/

# Start the web inspection desk
uvicorn birthwatch.web.app:app --reload
```

### Build & Run with the Disposable Docker Worker

```bash
docker build -f Dockerfile.worker -t birthwatch-worker:latest .
BIRTHWATCH_INSPECTOR_MODE=docker uvicorn birthwatch.web.app:app
```

## Optional Threat-List API Keys

When API keys are not set, BirthWatch honestly marks those providers as `unavailable` and stamps otherwise-clean sites **`NEEDS REVIEW`** instead of faking an **`APPROVED`** stamp.

| Environment variable | Purpose |
| --- | --- |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Enables Google Safe Browsing v4 URL matching |
| `URLHAUS_AUTH_KEY` | Enables abuse.ch URLhaus API lookups |
| `BIRTHWATCH_INSPECTOR_MODE` | `auto` (default), `docker`, or `local` |
| `BIRTHWATCH_MAX_CONCURRENT` | Max concurrent inspections (default `2`) |

## Project Structure

```text
birthwatch/
├── safety/      # URL, IP, cloud metadata, redirect, download, size/time, text guards + CLI
├── inspector/   # DNS-pinning forward proxy, Playwright inspector, worker CLI, Docker runner
├── checks/      # RDAP domain age, TLS certificate check, Google Safe Browsing & URLhaus
├── report/      # Plain-language analyzer, strict 3-verdict engine, inspection pipeline
└── web/         # FastAPI app, stamp desk UI (birthwatch-stamp-ui.html design), demos, README viewer
tests/
├── test_safety.py                # 183 SSRF/protocol/DNS/redirect/download/limit tests
└── test_inspector_and_report.py  # Proxy, Docker flags, async redirects, checks, verdict & API tests
Dockerfile.vercel                 # Production non-root container image for Vercel
Dockerfile.worker                 # Disposable per-URL worker container image
```

## Deployment

Deployed as a non-root container-image Function on Vercel (`Dockerfile.vercel`, UID `10001`, `PORT=8080`, Fluid Compute). The small `README` pill in the top-right corner of the app opens this README directly at `/readme`.
