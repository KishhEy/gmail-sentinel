# Gmail Sentinel

A privacy-first, **\$0** Gmail triage, categorization, reporting, and email security bot built in Python.

---

## Features
- **Smart Categorization:** `Very Important`, `Finance`, `Investments`, `Job Applications`, `Socials`, `Ads/Promotions`, `Suspicious/Spam`, and `General`.
- **Email Security Analyzer (0–100 Risk Score):**
  - SPF, DKIM, and DMARC header verification
  - `Reply-To` domain mismatch checks
  - Brand impersonation / lookalike domain detection
  - Suspicious URL checks (shorteners, raw IPs, risky TLDs, insecure HTTP login links)
  - Risky attachment detection (`.exe`, `.xlsm`, `.docm`, `.js`, etc.)
  - Phishing urgency phrase detection
  - **Prompt-injection detection & sanitization** for LLM safety
- **Structured Extractors:**
  - **Job Application Pipeline** (company name & stage: `Applied`, `Assessment`, `Interview`, `Offer`, `Rejected`)
  - **Finance & Investment Highlights** (amounts and due dates)
- **Daily Digest Reports:** Clean **Markdown** and **HTML** reports.
- **Local Persistence & Audit Log:** SQLite database prevents duplicate processing and logs every action.
- **Optional Local AI:** Supports **Ollama** so email content never leaves your computer.

---

## 100% Free Stack (\$0)
| Component | Cost |
| :--- | :--- |
| Python + SQLite + Markdown/HTML reports | **\$0** |
| Docker Desktop (Personal use) | **\$0** |
| Google Cloud Gmail API (OAuth 2.0) | **\$0** |
| Rule-based classifier & security checks | **\$0** |
| Optional local AI (Ollama) | **\$0** |
| Scheduling (Windows Task Scheduler) | **\$0** |

---

## Prerequisites
- **Python 3.11+** (verified working on 3.14)
- **Docker Desktop** *(optional, for containerized runs)*
- **A Google account** *(only needed when switching from demo mode to live Gmail)*

---

## Setup Guide

### Step 1: Go to the Project Folder
```powershell
cd path\to\gmail_sentinel
```

### Step 2: Test Immediately in Demo Mode (No Credentials Needed)
Demo mode uses only Python's standard library and runs on a synthetic inbox covering every category and phishing test case.

```powershell
python main.py --mode demo
```

Check stored stats and tracked job applications:
```powershell
python main.py --stats
```

Open the generated HTML or Markdown report inside the `reports/` folder.

---

### Step 3: Run with Docker (Recommended, 100% Free)
1. Start **Docker Desktop**.
2. Build and run the container:
   ```powershell
   docker compose up --build
   ```
3. Your SQLite database and generated reports are persisted locally in `./data/`:
   - `./data/gmail_sentinel.db`
   - `./data/reports/`

---

### Step 4: Connect Your Live Gmail Inbox (OAuth 2.0)
> You only need to do this once. Your password is never stored.

1. **Install Python dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
2. **Create Google Cloud OAuth credentials:**
   - Go to [Google Cloud Console](https://console.cloud.google.com/) and create a new project (e.g., `gmail-sentinel`).
   - Go to **APIs & Services → Library**, search for **Gmail API**, and click **Enable**.
   - Go to **APIs & Services → OAuth consent screen**:
     - Choose **External**, fill in an app name and your email, and save.
     - Under **Test users**, add your own Gmail address.
   - Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
     - Application type: **Desktop app**.
     - Download the JSON file and save it as `credentials.json` inside your project folder.
3. **Create your `.env` file:**
   - **Command Prompt (`cmd`):**
     ```cmd
     copy .env.example .env
     ```
   - **PowerShell:**
     ```powershell
     Copy-Item .env.example .env
     ```
   Open `.env` and confirm:
   ```env
   SENTINEL_MODE=live
   GMAIL_ENABLE_LABELING=false
   ```
   *(Keep `GMAIL_ENABLE_LABELING=false` for read-only access. Set it to `true` only if you want the bot to create and apply `Sentinel/<Category>` labels in Gmail.)*
4. **Run the first live login (on Windows host):**
   ```cmd
   python main.py --mode live --max-results 25
   ```
   A browser window will open asking you to sign in and approve access. After approval, `token.json` is saved locally for future runs, and your first digest report is generated in `reports/`.

---

### Step 5: Run Live Gmail Mode Inside Docker
After `token.json` is generated in Step 4:
1. Open [docker-compose.yml](docker-compose.yml).
2. Ensure these two lines are mounted under `volumes`:
   ```yaml
   - ./credentials.json:/app/credentials.json:ro
   - ./token.json:/app/token.json
   ```
3. Ensure `command` is set to `live`:
   ```yaml
   command: ["python", "main.py", "--mode", "live"]
   ```
4. Start **Docker Desktop** and run:
   ```cmd
   docker compose up --build
   ```
   Your database and reports will now be saved in `./data/` (`./data/gmail_sentinel.db` and `./data/reports/`).

> **Tip:** To inspect what the bot has processed so far at any time, run:
> ```cmd
> python main.py --stats
> ```

---

## Optional Enhancements (Still \$0)

### Local-First AI with Ollama
1. Install [Ollama](https://ollama.com/) and pull a small model:
   ```powershell
   ollama pull llama3.2
   ```
2. Update `.env`:
   ```env
   AI_PROVIDER=ollama
   OLLAMA_BASE_URL=http://localhost:11434
   OLLAMA_MODEL=llama3.2
   ```
*(If Ollama isn't running, the bot automatically falls back to its rule-based classifier.)*

### Free Automatic Scheduling (Windows Task Scheduler)
1. Open **Task Scheduler → Create Basic Task**.
2. Name it `Gmail Sentinel Daily Digest` and choose **Daily** (e.g., 8:00 AM).
3. Action: **Start a program**
   - **Program/script:** `docker` *(or `python` if running directly)*
   - **Add arguments:** `compose up` *(or `main.py --mode live`)*
   - **Start in:** `path\to\gmail_sentinel`

---

## Running Tests & Useful Commands
```powershell
# Run unit tests
python -m unittest discover -s tests -v

# Reprocess emails already saved in SQLite
python main.py --mode demo --force

# Generate only Markdown or only HTML
python main.py --mode demo --format md
python main.py --mode demo --format html

# Show database summary & job application tracker
python main.py --stats
```

---

## Security & Privacy Notes
- **Never commit** `.env`, `credentials.json`, `token.json`, `*.db`, `reports/`, or `data/` — all are excluded in [.gitignore](.gitignore) and [.dockerignore](.dockerignore).
- The bot starts in **read-only mode** (`gmail.readonly`) and **never auto-deletes emails**.
- The Docker container runs as a **non-root user** (`sentinel`).
- Email bodies are sanitized before being passed to any LLM to defend against prompt injection.

---

## Project Structure
```text
gmail_sentinel/
├── main.py                 # CLI entry point
├── Dockerfile              # Non-root Python 3.12 container
├── docker-compose.yml      # Local volume persistence & live-mode mounts
├── .dockerignore           # Keeps secrets out of Docker images
├── .env.example            # Configuration template
├── .gitignore              # Keeps secrets, DBs & reports out of Git
├── requirements.txt        # Dependencies for live Gmail API & tests
├── sentinel/
│   ├── config.py           # Environment config loader
│   ├── models.py           # Dataclasses & category definitions
│   ├── security.py         # SPF/DKIM/DMARC, spoofing, URL/attachment & prompt-injection checks
│   ├── classifier.py       # Hybrid rule-based + optional Ollama classifier & extractors
│   ├── gmail_client.py     # OAuth 2.0 Gmail API v1 client
│   ├── demo_data.py        # Synthetic inbox for safe testing
│   ├── storage.py          # SQLite persistence, job tracker & audit logs
│   ├── reporter.py         # Markdown & HTML digest generators
│   └── pipeline.py         # End-to-end orchestrator
└── tests/
    └── test_bot.py         # Unit tests
```
