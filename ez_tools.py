"""
ez_tools.py - the agent's tools.

One Python function per Eric Zimmerman tool (PECmd, MFTECmd, RECmd).
Each function runs the tool once (output CSV is cached in ./output),
filters the CSV and returns AT MOST 20 useful rows, each with its row number,
so every finding can point back to "file + row".

Evidence safety: the tools only READ from ./evidence and only WRITE to ./output.
"""
import csv
import hashlib
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
EVIDENCE = Path(os.getenv("EVIDENCE_DIR", BASE / "evidence")).resolve()
OUTPUT = Path(os.getenv("OUTPUT_DIR", BASE / "output")).resolve()
EZ_DIR = Path(os.getenv("EZ_TOOLS_DIR", BASE / "ez_tools")).resolve()
SKILLS = BASE / "skills"
FINDINGS_FILE = BASE / "findings.json"
REPORT_FILE = BASE / "report.md"
MAX_ROWS = 20
MAX_CELL = 90  # cut long cells so answers stay small for the free Groq tier (8k tokens/min)

csv.field_size_limit(10**8)


# ---------------------------------------------------------------- helpers
def _check_paths():
    """Refuse to run if the output folder is inside the evidence folder."""
    if OUTPUT == EVIDENCE or EVIDENCE in OUTPUT.parents:
        raise RuntimeError("OUTPUT_DIR must not be inside EVIDENCE_DIR (never write to evidence).")
    OUTPUT.mkdir(parents=True, exist_ok=True)


def _find_tool(name):
    """Find PECmd.exe (Windows) or PECmd.dll (Linux/macOS, run with dotnet) inside EZ_TOOLS_DIR."""
    order = [".exe", ".dll"] if platform.system() == "Windows" else [".dll", ".exe"]
    for ext in order:
        hits = sorted(EZ_DIR.rglob(name + ext))
        if hits:
            return [str(hits[0])] if ext == ".exe" else ["dotnet", str(hits[0])]
    raise FileNotFoundError(f"{name} not found under {EZ_DIR}. Set EZ_TOOLS_DIR in .env")


def _run(cmd):
    print("   $ " + " ".join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    if p.returncode != 0:
        raise RuntimeError(f"Tool failed (exit {p.returncode}): {(p.stderr or p.stdout)[-800:]}")


def _cached_csv(folder, csv_name, cmd_builder, refresh=False):
    """Run the tool only if its CSV does not exist yet, then return the CSV path."""
    _check_paths()
    out_dir = OUTPUT / folder
    out_csv = out_dir / csv_name
    if refresh or not out_csv.exists():
        out_dir.mkdir(parents=True, exist_ok=True)
        _run(cmd_builder(out_dir))
    if not out_csv.exists():
        raise FileNotFoundError(f"Expected output {out_csv} was not created.")
    return out_csv


def _rows(csv_path):
    """Yield (row_number, dict). Row 1 = first data row under the header."""
    with open(csv_path, newline="", encoding="utf-8-sig", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f), start=1):
            yield i, row


def _cut(v):
    v = (v or "").strip()
    return v if len(v) <= MAX_CELL else v[:MAX_CELL] + "..."


def _pack(tool, csv_path, matches, keys, note=""):
    rows = []
    for n, r in matches[:MAX_ROWS]:
        row = {"row": n}
        for k in keys:
            v = r.get(k, "") or ""
            if k == "SourceFilename":          # full path -> just the file name
                v = v.replace("/", "\\").split("\\")[-1]
            if k == "KeyPath" and len(v) > MAX_CELL:  # keep the useful end of registry paths
                v = "..." + v[-MAX_CELL:]
            row[k] = _cut(v)
        rows.append(row)
    return {
        "tool": tool,
        "source_file": str(csv_path.relative_to(BASE)) if BASE in csv_path.parents else str(csv_path),
        "total_matches": len(matches),
        "returned": len(rows),
        "note": note,
        "rows": rows,
    }


def _has(text, word):
    return word.lower() in (text or "").lower()


# ---------------------------------------------------------------- PECmd
def run_pecmd(keyword: str = "", refresh: bool = False):
    """Program execution from Prefetch. Filter by executable name (or loaded file). Newest LastRun first."""
    out = _cached_csv(
        "pecmd", "pecmd.csv",
        lambda d: _find_tool("PECmd") + ["-d", str(EVIDENCE / "Prefetch"), "--csv", str(d), "--csvf", "pecmd.csv", "-q"],
        refresh,
    )
    matches = [(n, r) for n, r in _rows(out)
               if not keyword or _has(r.get("ExecutableName"), keyword) or _has(r.get("FilesLoaded"), keyword)]
    matches.sort(key=lambda x: x[1].get("LastRun", ""), reverse=True)
    keys = ["ExecutableName", "RunCount", "LastRun", "PreviousRun0", "SourceCreated", "SourceFilename"]
    return _pack("PECmd", out, matches, keys)


# ---------------------------------------------------------------- MFTECmd
def run_mftecmd(keyword: str = "", extension: str = "", path_contains: str = "",
                deleted_only: bool = False, refresh: bool = False):
    """File system ($MFT). At least one filter is needed. Newest Created0x10 first."""
    if not (keyword or extension or path_contains or deleted_only):
        return {"error": "Give at least one filter: keyword, extension (e.g. .exe), path_contains, or deleted_only=true."}
    out = _cached_csv(
        "mftecmd", "mft.csv",
        lambda d: _find_tool("MFTECmd") + ["-f", str(EVIDENCE / "$MFT"), "--csv", str(d), "--csvf", "mft.csv"],
        refresh,
    )
    ext = extension.lower().lstrip(".")
    matches = []
    for n, r in _rows(out):
        if keyword and not _has(r.get("FileName"), keyword):
            continue
        if ext and (r.get("Extension") or "").lower().lstrip(".") != ext:
            continue
        if path_contains and not _has(r.get("ParentPath"), path_contains):
            continue
        if deleted_only and (r.get("InUse") or "").lower() != "false":
            continue
        matches.append((n, r))
    matches.sort(key=lambda x: x[1].get("Created0x10", ""), reverse=True)
    keys = ["EntryNumber", "InUse", "ParentPath", "FileName", "FileSize",
            "Created0x10", "LastModified0x10", "Created0x30", "SI<FN"]
    return _pack("MFTECmd", out, matches, keys,
                 note="InUse=False means deleted. SI<FN=True can mean timestomping.")


# ---------------------------------------------------------------- RECmd
def _batch_file():
    if os.getenv("RECMD_BATCH"):
        return os.getenv("RECMD_BATCH")
    hits = sorted(EZ_DIR.rglob("Kroll_Batch.reb"))
    if not hits:
        raise FileNotFoundError("Kroll_Batch.reb not found (it ships in RECmd\\BatchExamples). Set RECMD_BATCH in .env")
    return str(hits[0])


def run_recmd(category: str = "", keyword: str = "", refresh: bool = False):
    """Registry (SYSTEM, SOFTWARE, NTUSER.DAT) via RECmd + Kroll batch file.
    category='list' shows the available categories (e.g. Autoruns, Devices, Program Execution)."""
    extra = os.getenv("RECMD_EXTRA_ARGS", "--nl").split()
    out = _cached_csv(
        "recmd", "recmd.csv",
        lambda d: _find_tool("RECmd") + ["-d", str(EVIDENCE / "Registry"), "--bn", _batch_file(),
                                         "--csv", str(d), "--csvf", "recmd.csv"] + extra,
        refresh,
    )
    if category.lower() == "list":
        counts = {}
        for _, r in _rows(out):
            c = r.get("Category", "")
            counts[c] = counts.get(c, 0) + 1
        return {"tool": "RECmd", "categories": counts}
    matches = []
    for n, r in _rows(out):
        if category and not _has(r.get("Category"), category):
            continue
        if keyword and not any(_has(r.get(k), keyword) for k in
                               ("Description", "KeyPath", "ValueName", "ValueData", "ValueData2")):
            continue
        matches.append((n, r))
    matches.sort(key=lambda x: x[1].get("LastWriteTimestamp", ""), reverse=True)
    keys = ["HiveType", "Category", "Description", "KeyPath", "ValueName",
            "ValueData", "ValueData2", "LastWriteTimestamp"]
    return _pack("RECmd", out, matches, keys)


# ---------------------------------------------------------------- findings
def _load_findings():
    if FINDINGS_FILE.exists():
        return json.loads(FINDINGS_FILE.read_text(encoding="utf-8"))
    return []


def _placeholder(text):
    for p in ("XYZ", "TBD", "PLACEHOLDER", "UNKNOWN SERIAL"):
        if p.lower() in (text or "").lower():
            return p
    return ""


def fix_finding(finding_id: str, description: str):
    """Correct the description of a saved finding (its source file + row never change)."""
    bad = _placeholder(description)
    if bad:
        return {"error": f"Do not use placeholder text ('{bad}'). Copy the real value from the row."}
    findings = _load_findings()
    for f in findings:
        if f["id"] == finding_id:
            f["description"] = description
            FINDINGS_FILE.write_text(json.dumps(findings, indent=2), encoding="utf-8")
            return {"fixed": finding_id}
    return {"error": f"No finding {finding_id}. Saved: {[f['id'] for f in findings]}"}


def save_finding(title: str, description: str, tool: str, source_file: str,
                 source_row: int, artifact_time: str = "", category: str = ""):
    """Store one finding WITH its source (CSV file + row) in findings.json.
    Checks: the file and row exist, the time really appears in that row, and no duplicates."""
    if not source_file or not source_row:
        return {"error": "A finding needs source_file and source_row. Do not save guesses."}
    bad = _placeholder(title + " " + description)
    if bad:
        return {"error": f"Do not use placeholder text ('{bad}'). Copy the real value from the row."}
    source_file = source_file.replace("\\", "/")
    path = BASE / source_file
    if not path.exists():
        return {"error": f"source_file {source_file} does not exist. Use the source_file value a tool returned."}
    row = next((r for n, r in _rows(path) if n == int(source_row)), None)
    if row is None:
        return {"error": f"Row {source_row} does not exist in {source_file}."}
    if artifact_time:
        t = artifact_time.strip()
        if not any(t in (v or "") for v in row.values()):
            times = {k: v for k, v in row.items() if v and v[:2] in ("19", "20") and "-" in v[:8]}
            return {"error": f"artifact_time '{t}' is not in row {source_row}. "
                             f"Copy a time exactly from that row: {dict(list(times.items())[:6])}"}
    findings = _load_findings()
    norm = source_file.replace("\\", "/")
    for f in findings:
        if f["source_file"].replace("\\", "/") == norm and f["source_row"] == int(source_row):
            return {"error": f"This row is already saved as {f['id']}. Do not save duplicates."}
    fid = f"F-{len(findings) + 1:03d}"
    findings.append({
        "id": fid, "title": title, "description": description, "category": category,
        "tool": tool, "source_file": source_file, "source_row": int(source_row),
        "artifact_time": artifact_time,
        "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    FINDINGS_FILE.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return {"saved": fid}


# ---------------------------------------------------------------- skills + report
def load_skill(name: str):
    """Return the text of skills/<name>/SKILL.md."""
    f = SKILLS / name / "SKILL.md"
    if not f.exists():
        return {"error": f"Unknown skill {name}. Available: {list_skills()}"}
    return {"skill": name, "text": f.read_text(encoding="utf-8")}


def list_skills():
    return sorted(p.parent.name for p in SKILLS.glob("*/SKILL.md"))


def _cell(text):
    return str(text or "").replace("|", "/").replace("\n", " ").strip()


def write_report(summary: str, conclusion: str, title: str = "Windows Forensic Report"):
    """Write report.md. The agent writes the summary and conclusion; the findings table and
    timeline are built from findings.json, so every finding keeps its exact source (file + row)."""
    findings = _load_findings()
    if not findings:
        return {"error": "No findings saved yet. Save findings with save_finding first."}
    if not (summary or "").strip() or not (conclusion or "").strip():
        return {"error": "Give both a summary and a conclusion."}
    tools = [t for t, d in (("PECmd", "pecmd"), ("MFTECmd", "mftecmd"), ("RECmd", "recmd"))
             if (OUTPUT / d).exists()] or sorted({f["tool"] for f in findings})
    lines = [
        f"# {title}", "",
        "## 1. Case and scope", "",
        "- Evidence: Prefetch, $MFT, SYSTEM, SOFTWARE, NTUSER.DAT (exported copies, read only)",
        f"- Tools: {', '.join(tools)} (Eric Zimmerman tools) + Python agent",
        f"- Findings: {len(findings)}, each with its source CSV file and row", "",
        "## 2. Summary", "", summary.strip(), "",
        "## 3. Findings", "",
        "| ID | Finding | Time (UTC) | Tool | Source (file + row) |",
        "|----|---------|-----------|------|---------------------|",
    ]
    for f in findings:
        lines.append(f"| {f['id']} | **{_cell(f['title'])}** - {_cell(f['description'])} | "
                     f"{_cell(f.get('artifact_time'))} | {f['tool']} | "
                     f"`{f['source_file'].replace(chr(92), '/')}` row {f['source_row']} |")
    lines += ["", "## 4. Timeline", ""]
    for f in sorted(findings, key=lambda x: x.get("artifact_time") or "9999"):
        lines.append(f"- {f.get('artifact_time') or 'time not recorded'} - {f['title']} ({f['id']})")
    lines += ["", "## 5. Conclusion and limits", "", conclusion.strip(), ""]
    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")
    return {"written": "report.md", "findings_in_report": len(findings)}


# ---------------------------------------------------------------- evidence hashing
def hash_evidence():
    """SHA-256 of every file in the evidence folder (read only)."""
    result = {}
    for p in sorted(EVIDENCE.rglob("*")):
        if p.is_file():
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            result[str(p.relative_to(EVIDENCE))] = h.hexdigest()
    return result
