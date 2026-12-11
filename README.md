# EZ Forensic Agent

A small Python AI agent that investigates a Windows case with **Eric Zimmerman tools**
(PECmd, MFTECmd, RECmd), saves each finding with its source in `findings.json`, and writes `report.md`.

**Authors:
        Yousef Ahmed Fawzy - 231001984,
            Kareem Alshaer - 231012043**

## Start here (for grading)
| What | Where |
|---|---|
| Agent code | [`agent.py`](agent.py) (agent loop) and [`ez_tools.py`](ez_tools.py) (one function per EZ Tool, `save_finding`, `write_report`) |
| 4 skills | [`skills/`](skills) - evidence-safety, program-execution, persistence-and-usb, report-writing |
| Final report | [`report.md`](report.md) - 6 findings, each with its source (file + row) |
| Findings with sources | [`findings.json`](findings.json) |
| My manual test findings | [`MY_TEST_FINDINGS.md`](MY_TEST_FINDINGS.md) - the agent found all 4 |
| Screenshots | [`screenshots/`](screenshots/screenshots) |

The `.bat` files are optional Windows shortcuts. No API keys are stored in this repository.

## Dataset
**NIST CFReDS - Data Leakage Case** (Windows 7 PC image)
- Case page: https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html
- Hash values: https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html
- Downloaded `cfreds_2015_data_leakage_pc.E01` to `.E04`; all 4 SHA-1 values match the NIST hash page.

## Project layout
```
agent.py            agent loop (Groq, OpenAI-compatible API)
ez_tools.py         one function per EZ Tool + save_finding + fix_finding + write_report + hashing
skills/             4 SKILL.md playbooks
  evidence-safety/  program-execution/  persistence-and-usb/  report-writing/
MY_TEST_FINDINGS.md 4 findings I found manually first, to test the agent
findings.json       findings with source file + row (made by the agent)
report.md           final report (made by the agent)
run.bat / report.bat / check.bat   Windows shortcuts (see below)
evidence/           (not in git) exported artifacts - read only
output/             (not in git) EZ Tools CSVs + hash lists
```

## 1. Extract the artifacts (Windows, FTK Imager - free)
Open the E01 in FTK Imager (File > Add Evidence Item > Image File) and **Export Files** into:
```
evidence/
  Prefetch/            <- C:\Windows\Prefetch\*.pf
  $MFT                 <- root of the C: partition
  Registry/
    SYSTEM             <- C:\Windows\System32\config\SYSTEM
    SOFTWARE           <- C:\Windows\System32\config\SOFTWARE
    NTUSER.DAT         <- C:\Users\informant\NTUSER.DAT
```

## 2. Get the EZ Tools
Download PECmd, MFTECmd and RECmd (.NET 4 versions) from https://ericzimmerman.github.io/ into `ez_tools/`.
RECmd's zip includes `BatchExamples\Kroll_Batch.reb`, which the agent uses.

## 3. Install and configure
```bash
pip install -r requirements.txt
copy .env.example .env
```
Put your free Groq key (https://console.groq.com/keys) in `.env`. **`.env` is never committed.**

## 4. Run
```bash
python agent.py --test-tools        # runs the 3 tools once, no AI - checks paths
python agent.py                     # full investigation -> findings.json + report.md
python agent.py "Was any USB storage device connected?"   # ask the agent a question
python agent.py --report            # rewrite report.md from findings.json (one AI request)
```
Delete `findings.json` before a fresh run. Delete `output/` to re-run the EZ Tools.

On Windows you can also double-click:
- `check.bat`  - checks that the Groq key and model work
- `run.bat`    - full investigation from scratch -> findings.json + report.md
- `report.bat` - rewrites report.md from the saved findings.json with one AI request

## How it works
1. `agent.py` hashes every file in `evidence/` (SHA-256) before the run.
2. The model loads the skills it needs (`load_skill`) and calls the tools. Each tool returns **at most 20 rows**, each with its row number.
3. `save_finding` checks that the CSV file and row exist, that the time really appears in that row,
   that the row was not saved before, and that there is no placeholder text; then it stores the finding in `findings.json`.
4. `write_report` takes the agent's summary and conclusion and builds the findings table and timeline
   from `findings.json`, so every finding in `report.md` has its exact source (file + row).
5. Evidence is hashed again; the before/after result is added to `report.md`.

## Notes
- Model: `openai/gpt-oss-120b` on Groq (free tier). Requests are kept small to fit the free limit
  (about 8,000 tokens per minute and 200,000 per day). Change `MODEL` / `BASE_URL` in `.env` for another provider.
- If the free limit is reached, the agent waits automatically, or stops with a clear message if the daily limit is used up.
- No API keys are stored in this repository.
