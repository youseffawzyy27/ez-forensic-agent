---
name: evidence-safety
description: Load first in every case. Rules that keep the evidence unchanged and the work defensible.
---

# Evidence safety

## Rules
1. **Work on a copy only.** `evidence/` holds files *exported* from the image. The original E01 is never touched.
2. **Hash before and after.** `agent.py` hashes every file in `evidence/` (SHA-256) before the run and after it,
   and writes the result in `output/hashes_before.json`, `output/hashes_after.json` and in report.md.
3. **Never write, move, rename or delete** anything in `evidence/`. Tools read from `evidence/` and write CSVs to `output/` only.
4. **Tool output is the only truth.** If a fact is not in a tool result, it is not a finding.
5. **Keep the trail.** Each finding stores the CSV file and row number that proves it.

## What this means for you (the agent)
- Do not ask to run any command except the provided tools.
- Before saving a finding, re-read the row in the tool result and copy `source_file` and `row` exactly.
- Times in EZ Tools output are UTC. Keep them as UTC; do not convert.
