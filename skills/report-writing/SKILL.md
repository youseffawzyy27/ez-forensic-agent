---
name: report-writing
description: How to write report.md with write_report. Every finding has a source (file + row). No guessing.
---

# Report writing

Call `write_report(summary=..., conclusion=...)` once, after all findings are saved.
The tool builds the report from findings.json, so every finding automatically keeps its
**source (CSV file + row)**, its time and its tool. You only write two short texts.

## Report structure (built by the tool)
1. Case and scope - evidence and tools used
2. Summary - **you write this**
3. Findings table - ID | Finding | Time (UTC) | Tool | Source (file + row)
4. Timeline - findings sorted by time
5. Conclusion and limits - **you write this**
6. Evidence integrity - hashes before/after, added by agent.py

## summary (3-5 sentences)
- Tell what happened in time order, using only saved findings, and cite IDs: "Eraser ran twice (F-001)".

## conclusion (3-5 sentences)
- What the evidence shows, what it does NOT show, and what to check next.

## Rules - no guessing
- Only facts that are in saved findings. Use "shows" / "indicates", never "proves" or invented motives.
- Do not claim exfiltration, intent or which files were copied unless a finding shows it.
  Write "not determined from the available artifacts" instead.
- Registry LastWriteTimestamp = when the key last changed, not "first connection".
- Times are UTC, exactly as saved.
