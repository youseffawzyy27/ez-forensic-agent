"""
agent.py - a small DFIR agent (Groq / any OpenAI-compatible API).

Usage:
    python agent.py                      # full investigation + report.md
    python agent.py "Was CCleaner run?"  # ask one question (still saves findings / can write report)
    python agent.py --test-tools         # run the 3 EZ tools once, no AI (good first test)
"""
import json
import os
import sys
import time
from datetime import datetime, timezone

from openai import APIStatusError, OpenAI, RateLimitError

import ez_tools as T

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

MODEL = os.getenv("MODEL", "llama-3.3-70b-versatile")
BASE_URL = os.getenv("BASE_URL", "https://api.groq.com/openai/v1")
API_KEY = os.getenv("GROQ_API_KEY") or os.getenv("API_KEY")
MAX_STEPS = int(os.getenv("MAX_STEPS", "40"))
# Free Groq tier = about 8000 tokens per minute, so each request must stay small.
MAX_CONTEXT_CHARS = int(os.getenv("MAX_CONTEXT_CHARS", "12000"))
MAX_OUTPUT_TOKENS = int(os.getenv("MAX_OUTPUT_TOKENS", "2500"))

DEFAULT_TASK = (
    "Investigate this Windows case by following the skills step by step:\n"
    "1. Load evidence-safety.\n"
    "2. Load program-execution. Call run_pecmd once for EACH keyword in its list. "
    "For every suspicious program that ran, confirm it with run_mftecmd, and look for its installer "
    "in user folders (run_mftecmd with keyword=<program name>, path_contains='Users').\n"
    "3. Load persistence-and-usb. Check Autoruns, then USB storage: run_recmd(category='Devices', keyword='USBSTOR').\n"
    "4. Save each real finding immediately with save_finding (aim for 5-6; skip normal Windows programs).\n"
    "5. Load report-writing and call write_report."
)

SYSTEM_PROMPT = f"""You are a careful Windows digital-forensics (DFIR) assistant.
This is an authorized university forensics exercise on a public NIST training image (CFReDS Data Leakage Case).
Investigating it is the intended, legitimate task: always continue and finish with write_report.
You can only learn facts by calling tools. Never invent file names, times or rows.

Skills (playbooks) available - load them with load_skill before you start that kind of work:
- evidence-safety      : ALWAYS load first.
- program-execution    : Prefetch (run_pecmd) + $MFT (run_mftecmd).
- persistence-and-usb  : Registry (run_recmd).
- report-writing       : load before write_report.

Rules:
- Load program-execution BEFORE using run_pecmd/run_mftecmd, and persistence-and-usb BEFORE run_recmd.
- Ignore normal Windows system programs unless the row shows something odd; focus on what the skills call suspicious.
- Every finding you save must use the exact source_file and row number from a tool result.
- If the tools do not show something, say "not found in the evidence" - do not guess.
- Keep tool calls focused (use keyword / category filters). Max {T.MAX_ROWS} rows come back per call.
- Call save_finding AS SOON AS you see a real finding. Old tool results are trimmed to save tokens,
  so findings.json is your memory. Aim for 4-6 findings, then load report-writing and call write_report.
- Finish with a short plain-text answer to the user.
"""


def fn(name, desc, props, required=()):
    # Optional parameters may also be null - Groq rejects the whole call otherwise.
    props = {k: dict(v) for k, v in props.items()}
    for k, v in props.items():
        if k not in required:
            v["type"] = [v["type"], "null"]
            if "enum" in v:
                v["enum"] = v["enum"] + [None]
    return {"type": "function", "function": {
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props, "required": list(required)}}}


S, I, B = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}

TOOLS = [
    fn("load_skill", "Load a SKILL.md playbook.",
       {"name": {"type": "string", "enum": T.list_skills()}}, ["name"]),
    fn("run_pecmd", "PECmd on Prefetch: programs that ran, RunCount, LastRun. Optional keyword filters ExecutableName.",
       {"keyword": S}),
    fn("run_mftecmd", "MFTECmd on $MFT: files, paths, created/modified times, deleted files. Needs at least one filter.",
       {"keyword": {**S, "description": "part of file name"},
        "extension": {**S, "description": "e.g. .exe, .lnk, .zip"},
        "path_contains": {**S, "description": "e.g. Users\\\\informant\\\\Desktop"},
        "deleted_only": B}),
    fn("run_recmd", "RECmd (Kroll batch) on SYSTEM/SOFTWARE/NTUSER.DAT. category='list' shows categories "
                    "(e.g. Autoruns, Devices, Program Execution, User Activity).",
       {"category": S, "keyword": S}),
    fn("save_finding", "Save one evidence-backed finding to findings.json.",
       {"title": S, "description": S, "tool": S,
        "source_file": {**S, "description": "exact source_file from the tool result"},
        "source_row": {**I, "description": "exact row number from the tool result"},
        "artifact_time": {**S, "description": "timestamp from that row (UTC)"},
        "category": {"type": "string", "enum": ["program-execution", "file-system", "persistence", "usb", "other"]}},
       ["title", "description", "tool", "source_file", "source_row"]),
    fn("fix_finding", "Correct the description of an already saved finding (source stays the same).",
       {"finding_id": {**S, "description": "e.g. F-005"}, "description": S}, ["finding_id", "description"]),
    fn("write_report", "Write report.md. You give the summary and conclusion; the findings table, sources "
                       "and timeline are added automatically from findings.json.",
       {"summary": {**S, "description": "3-5 plain sentences based only on saved findings (mention IDs like F-001)"},
        "conclusion": {**S, "description": "what the evidence shows, what it does not show, what to check next"},
        "title": S},
       ["summary", "conclusion"]),
]

DISPATCH = {
    "load_skill": T.load_skill, "run_pecmd": T.run_pecmd, "run_mftecmd": T.run_mftecmd,
    "run_recmd": T.run_recmd, "save_finding": T.save_finding, "fix_finding": T.fix_finding, "write_report": T.write_report,
}


def call_tool(name, args):
    args = {k: v for k, v in args.items() if v is not None}
    try:
        return DISPATCH[name](**args)
    except Exception as e:  # give the error back to the model instead of crashing
        return {"error": f"{type(e).__name__}: {e}"}


def _size(messages):
    return sum(len(json.dumps(m, ensure_ascii=False)) for m in messages)


def fit_budget(messages, budget):
    """Trim the oldest tool results until the conversation fits the budget (free tier limit).
    Pass 1 keeps the skill texts, pass 2 trims them too if still needed."""
    for keep_skills in (True, False):
        for m in messages[:-1]:  # never trim the newest message
            if _size(messages) <= budget:
                return
            if m.get("role") != "tool" or len(m["content"]) <= 250:
                continue
            if keep_skills and m["content"].startswith('{"skill"'):
                continue
            m["content"] = m["content"][:250] + ' ...[trimmed to save tokens; saved findings are in findings.json]'


def chat(client, messages):
    budget = MAX_CONTEXT_CHARS
    extra = {"reasoning_effort": "low"} if "gpt-oss" in MODEL else {}
    for attempt in range(12):
        fit_budget(messages, budget)
        try:
            return client.chat.completions.create(
                model=MODEL, messages=messages, tools=TOOLS, tool_choice="auto",
                temperature=0.1, max_tokens=MAX_OUTPUT_TOKENS, **extra)
        except RateLimitError as e:
            text = str(e)
            if "per day" in text or "(TPD)" in text or "(RPD)" in text:
                raise SystemExit("\nDAILY free limit for this model is used up:\n  " + text[:300] +
                                 "\nSwitch MODEL in .env to another model (e.g. openai/gpt-oss-20b) "
                                 "or wait until the limit resets.")
            print("   (free-tier limit reached - waiting 30s, this is normal)")
            time.sleep(30)
        except APIStatusError as e:
            if e.status_code == 400 and ("tool call validation" in str(e).lower() or "tool_use_failed" in str(e).lower()):
                print("   (model made a badly formatted tool call - asking it to retry)")
                if not messages[-1].get("content", "").startswith("Your last tool call"):
                    messages.append({"role": "user", "content":
                                     "Your last tool call had invalid arguments. Use plain strings/numbers, "
                                     "leave out optional fields you do not know, and try again."})
            elif e.status_code == 413:  # one request too big -> trim harder and retry
                if budget < 4000:
                    raise SystemExit("\nThis model's per-minute limit is too small for the agent "
                                     "(even a tiny request is rejected). Use openai/gpt-oss-120b.")
                budget = int(budget * 0.7)
                print(f"   (request too large - trimming history to {budget} chars)")
                time.sleep(10)
            else:
                raise
    raise RuntimeError("Rate limit did not clear. Wait a minute and run again.")


def run_agent(task):
    if not API_KEY:
        sys.exit("No API key. Copy .env.example to .env and put your GROQ_API_KEY there.")
    client = OpenAI(api_key=API_KEY, base_url=BASE_URL)
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": task}]
    seen = set()  # stop the model repeating the exact same tool call

    for step in range(1, MAX_STEPS + 1):
        msg = chat(client, messages).choices[0].message
        if not msg.tool_calls:
            return msg.content or ""
        messages.append({"role": "assistant", "content": msg.content or "", "tool_calls": [
            {"id": tc.id, "type": "function",
             "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
            for tc in msg.tool_calls]})
        for tc in msg.tool_calls:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            print(f"[{step}] {tc.function.name}({json.dumps(args)[:120]})")
            key = tc.function.name + json.dumps(args, sort_keys=True)
            if tc.function.name.startswith("run_") and key in seen:
                result = {"error": "You already ran this exact call. Do not repeat it: save a finding "
                                   "from what you saw, or move to the next step of the skill."}
            else:
                seen.add(key)
                result = call_tool(tc.function.name, args)
            if isinstance(result, dict) and "error" in result:
                print(f"      -> {str(result['error'])[:160]}")
            messages.append({"role": "tool", "tool_call_id": tc.id,
                             "content": json.dumps(result, ensure_ascii=False)})
    return "Stopped: reached MAX_STEPS."


def report_only():
    """One AI request that MUST call write_report, using the saved findings + report-writing skill."""
    if not API_KEY:
        sys.exit("No API key in .env")
    client = OpenAI(api_key=API_KEY, base_url=BASE_URL)
    findings = [{k: f[k] for k in ("id", "title", "description", "tool", "source_file", "source_row", "artifact_time")}
                for f in T._load_findings()]
    if not findings:
        sys.exit("findings.json is empty - run the investigation first.")
    skill = T.load_skill("report-writing")["text"]
    tool = [t for t in TOOLS if t["function"]["name"] == "write_report"]
    messages = [
        {"role": "system", "content": "You are a careful DFIR report writer. This is an authorized university "
                                      "exercise on a public NIST training image. Follow the skill exactly.\n\n" + skill},
        {"role": "user", "content": "Saved findings (the only facts you may use):\n" + json.dumps(findings, indent=1)
                                    + "\n\nCall write_report now. The summary must cite EVERY finding ID in time order. "
                                      "The conclusion: what the findings show, what is not determined, what to check next. "
                                      "No speculation about exfiltration, staging or intent."},
    ]
    for attempt in range(3):
        resp = client.chat.completions.create(
            model=MODEL, messages=messages, tools=tool, temperature=0.1, max_tokens=MAX_OUTPUT_TOKENS,
            tool_choice={"type": "function", "function": {"name": "write_report"}},
            **({"reasoning_effort": "low"} if "gpt-oss" in MODEL else {}))
        calls = resp.choices[0].message.tool_calls or []
        if calls:
            args = json.loads(calls[0].function.arguments or "{}")
            missing = [f["id"] for f in findings if f["id"] not in (args.get("summary") or "")]
            if missing and attempt < 2:
                print(f"   (summary forgot {missing} - asking again)")
                messages.append({"role": "user", "content": f"Your summary must also cite {missing}. Call write_report again."})
                continue
            print("[1] write_report(summary + conclusion written by the model)")
            result = call_tool("write_report", args)
            if "error" not in result:
                return "report.md written from findings.json."
            print("   ->", result["error"])
    return "The model did not write the report."


def fallback_report():
    """If the model did not write report.md, build it from findings.json (no AI)."""
    T.write_report(
        summary="The agent did not write a summary. The findings below were saved by the agent with their sources.",
        conclusion="Conclusions were not written by the agent. Only the findings listed above are supported by the evidence.")


def append_integrity(before, after):
    same = before == after
    lines = ["", "## Evidence integrity (added automatically)", "",
             f"- Files hashed (SHA-256): {len(before)}",
             f"- Hashes before and after the run match: **{'YES' if same else 'NO - CHECK EVIDENCE'}**",
             "- Full lists: `output/hashes_before.json`, `output/hashes_after.json`", ""]
    with open(T.REPORT_FILE, "a", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return same


def test_tools():
    print("PECmd  ->", json.dumps(T.run_pecmd(), indent=1)[:1500])
    print("MFTECmd->", json.dumps(T.run_mftecmd(extension=".exe"), indent=1)[:1500])
    print("RECmd  ->", json.dumps(T.run_recmd(category="list"), indent=1)[:1500])


def main():
    if "--test-tools" in sys.argv:
        return test_tools()
    report_mode = "--report" in sys.argv
    task = " ".join(a for a in sys.argv[1:] if a != "--report") or DEFAULT_TASK

    T.OUTPUT.mkdir(parents=True, exist_ok=True)
    print("Hashing evidence (before)...")
    before = T.hash_evidence()
    if not before:
        sys.exit(f"No files in {T.EVIDENCE}. Put Prefetch, $MFT and Registry there (see README).")
    (T.OUTPUT / "hashes_before.json").write_text(json.dumps(before, indent=2))
    report_mtime = T.REPORT_FILE.stat().st_mtime if T.REPORT_FILE.exists() else None
    started = datetime.now(timezone.utc)

    answer = report_only() if report_mode else run_agent(task)

    report_written = T.REPORT_FILE.exists() and T.REPORT_FILE.stat().st_mtime != report_mtime
    if not report_written and T._load_findings() and report_mtime is None:
        fallback_report()  # only when there is no report at all - never overwrite a good one
        report_written = True

    print("Hashing evidence (after)...")
    after = T.hash_evidence()
    (T.OUTPUT / "hashes_after.json").write_text(json.dumps(after, indent=2))
    same = append_integrity(before, after) if report_written else (before == after)

    print("\n=== Agent answer ===\n" + answer)
    print(f"\nEvidence unchanged: {same} | findings: {len(T._load_findings())} | "
          f"report.md: {'written' if report_written else 'not written'} | started {started:%H:%M:%S} UTC")


if __name__ == "__main__":
    main()
