Made by [NEO - Your Autonomous AI Agent](https://heyneo.so)

---

# nuclei-ai

Scan any website for vulnerabilities and get plain-English explanations of every finding — powered by [Nuclei](https://github.com/projectdiscovery/nuclei) and an LLM.

No security experience needed. Nuclei installs itself automatically on first run.

---

## Get started in 60 seconds

**Step 1 — clone and install**
```bash
# clone the repo 
cd nuclei-ai
pip install -e .
```

**Step 2 — add your API key** (free at [openrouter.ai](https://openrouter.ai))
```bash
cp .env.example .env
# open .env and set:  OPENROUTER_API_KEY=sk-or-...
```

**Step 3 — scan**
```bash
nuclei-ai scan -u https://example.com
```

That's it. Nuclei (~60 MB) downloads automatically the first time.

> **No API key yet?** You can still scan without AI explanations:
> ```bash
> nuclei-ai scan -u https://example.com --no-llm
> ```

---

## Example runs

### Basic scan with AI explanations
```bash
nuclei-ai scan -u https://testphp.vulnweb.com
```
```
╭───────────────────────────────────────────────────────────╮
│ Nuclei AI Security Scanner                                │
│ Automated vulnerability scanning with AI-powered insights │
╰───────────────────────────────────────────────────────────╯

✓ Nuclei ready
✓ Scan complete: 4 findings
✓ AI analysis complete: 4 explanations

╭─ Executive Summary ──────────────────────────────────────╮
│ Target:          https://testphp.vulnweb.com             │
│ Scan Duration:   18.3 seconds                            │
│ Total Findings:  4                                       │
│ Severities:      low, medium, high, critical             │
╰──────────────────────────────────────────────────────────╯

╭─ 1. SQL Injection ───────────────────────────────────────╮
│ Urgency: Critical                                        │
│                                                          │
│ Explanation: An attacker can send crafted input to your  │
│ search form that breaks out of the SQL query and reads   │
│ or deletes your entire database. No authentication       │
│ required.                                                │
│                                                          │
│ Code Fix:                                                │
│   # BAD                                                  │
│   query = f"SELECT * FROM users WHERE id = {user_id}"   │
│   # GOOD                                                 │
│   query = "SELECT * FROM users WHERE id = ?"            │
│   cursor.execute(query, (user_id,))                      │
│                                                          │
│ Remediation Steps:                                       │
│   • Replace all string-formatted SQL with parameterized  │
│     queries or an ORM                                    │
│   • Add input validation at every entry point            │
│   • Run sqlmap against your own site to find all spots   │
╰──────────────────────────────────────────────────────────╯

  Severity   Name                          Host
  ────────────────────────────────────────────────────────
  CRITICAL   SQL Injection                 testphp.vulnweb.com
  HIGH       Cross-Site Scripting (XSS)    testphp.vulnweb.com
  MEDIUM     Directory Listing Enabled     testphp.vulnweb.com
  LOW        Missing Security Headers      testphp.vulnweb.com

⚠ Found 4 vulnerabilities
```

---

### Critical and high only
```bash
nuclei-ai scan -u https://example.com -s critical,high
```

---

### Save a full HTML report
```bash
nuclei-ai scan -u https://example.com -o report.html
```
Opens cleanly in any browser. Good for sharing with your team.

---

### Fast scan — no AI, no API key required
```bash
nuclei-ai scan -u https://example.com --no-llm
```
Runs the full Nuclei scan and shows a findings table. ~10× faster, no cost.

---

### Use a different AI model
```bash
# In .env:
NUCLEI_AI_MODEL=anthropic/claude-4.6-sonnet

nuclei-ai scan -u https://example.com
```
Any model on [openrouter.ai/models](https://openrouter.ai/models) works.

---

### Use a Nuclei binary you already have
```bash
# In .env:
NUCLEI_PATH=/usr/local/bin/nuclei

nuclei-ai scan -u https://example.com
```
Skips the auto-download entirely.

---

### Longer timeout for slow targets
```bash
nuclei-ai scan -u https://example.com -t 900
```

---

### CI/CD — fail the build on any finding
```bash
nuclei-ai scan -u https://staging.example.com --no-llm
# exit 0 = clean, exit 1 = findings, exit 2 = error
```

---

## All options

```
nuclei-ai scan [OPTIONS]

  -u, --target URL        Target URL to scan  [required]
  -s, --severity TEXT     Comma-separated severities  [default: low,medium,high,critical]
      --no-llm            Skip AI analysis — faster, no API key needed
  -k, --api-key TEXT      OpenRouter API key (or set OPENROUTER_API_KEY in .env)
  -o, --output PATH       Save HTML report to this file
  -t, --timeout INT       Scan timeout in seconds  [default: 600]
  -v, --verbose           Show debug output
```

---

## How it works

```
 You                 nuclei-ai           Nuclei            OpenRouter
  │                     │                  │                   │
  │  nuclei-ai scan     │                  │                   │
  │────────────────────>│                  │                   │
  │                     │  already in PATH?│                   │
  │                     │─────────────────>│                   │
  │                     │  if not, auto-   │                   │
  │                     │  download binary │                   │
  │                     │  nuclei -u <url> │                   │
  │                     │─────────────────>│                   │
  │                     │  findings (JSON) │                   │
  │                     │<─────────────────│                   │
  │                     │       top 10 findings                │
  │                     │─────────────────────────────────────>│
  │                     │       plain-English explanations     │
  │                     │<─────────────────────────────────────│
  │   terminal report   │                  │                   │
  │  (+ HTML if -o set) │                  │                   │
  │<────────────────────│                  │                   │
```

---

## Requirements

- Python 3.8 or newer
- Internet access (to download Nuclei on first run and call the LLM API)
- An [OpenRouter](https://openrouter.ai) API key — free tier is enough for testing

No other dependencies. Everything else installs via `pip install -e .`.

---

## Configuration (`.env`)

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `OPENROUTER_API_KEY` | Yes (unless `--no-llm`) | — | Your OpenRouter key |
| `NUCLEI_AI_MODEL` | No | `openai/gpt-4o` | Any OpenRouter model ID |
| `NUCLEI_AI_NUCLEI_VERSION` | No | `v3.3.0` | Nuclei version to download |
| `NUCLEI_PATH` | No | auto-detected | Path to an existing Nuclei binary |
| `NUCLEI_AI_INSTALL_DIR` | No | `~/.nuclei-ai` | Where to store the managed binary |

---

## Error reference

| Message | Cause | Fix |
|---------|-------|-----|
| `Error: invalid target URL — must be http:// or https://` | URL has no scheme | Use `https://example.com` not `example.com` |
| `Error: nuclei scan failed — check target is reachable` | Host unreachable or Nuclei crashed | Make sure the URL is publicly accessible |
| `Error: OPENROUTER_API_KEY missing — add it to .env` | No API key configured | Add the key to `.env` or pass `--no-llm` |

---

## Project structure

```
nuclei-ai/
├── src/
│   ├── cli.py           # CLI entry point (Click)
│   ├── scanner.py       # Runs Nuclei, parses JSON output
│   ├── installer.py     # Auto-downloads Nuclei binary if needed
│   ├── llm_reporter.py  # Calls OpenRouter, renders Rich report
│   └── __version__.py   # Single source of truth for version
├── templates/
│   └── report.html      # Jinja2 HTML report template
├── tests/
│   └── test_e2e.py      # 55 end-to-end tests
├── requirements.txt
├── setup.py
├── .env.example
└── README.md
```

---

## Running tests

```bash
pip install pytest
pytest tests/test_e2e.py -v
```

Live scan test (hits a real URL — takes ~2 min):
```bash
NUCLEI_INTEGRATION_TEST=1 pytest tests/test_e2e.py -v -k live
```

---

## License

MIT

---

Made by [NEO - Your Autonomous AI Agent](https://heyneo.so)
