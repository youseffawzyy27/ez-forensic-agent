---
name: program-execution
description: Prove which programs ran and when, using Prefetch (run_pecmd) and confirm the files with $MFT (run_mftecmd).
---

# Program execution (Prefetch + MFT)

## Why
A Prefetch file (`NAME.EXE-HASH.pf`) is created when a program runs. PECmd gives the **run count**
and up to **8 last run times**. The $MFT tells you where the program file is and when it was created.

## Steps
1. Do NOT start with `run_pecmd()` without a keyword: the newest rows are mostly normal Windows programs.
2. Call `run_pecmd(keyword=...)` once for EACH keyword below (one call per keyword):
   - wiping / anti-forensics: `ERASER`, `CCLEANER`, `SDELETE`, `CIPHER`
   - data transfer / cloud: `DROPBOX`, `GOOGLEDRIVE`, `ONEDRIVE`, browsers
   - archiving / burning: `7Z`, `WINRAR`, CD/DVD burning tools
   - admin / attacker tools: `PSEXEC`, `POWERSHELL`, `CMD`, `NET`, `MIMIKATZ`
   Skip keywords that return 0 rows. Normal Windows programs (DLLHOST, SVCHOST, SEARCH*, MCBUILDER, XPSRCHVW...) are NOT findings.
3. Confirm the program file on disk: `run_mftecmd(keyword="Eraser", extension=".exe")`.
   Note the `ParentPath` (e.g. Program Files vs Downloads/Desktop = more suspicious).
4. Optional: deleted files near the same time: `run_mftecmd(deleted_only=true, path_contains="Users")`.

## Save a finding when
- a suspicious program has a Prefetch row (save: name, RunCount, LastRun, file + row), or
- the $MFT shows the program/installer in a user folder or deleted.

## Do not
- Do not say a program "deleted files" only because it ran. Say "ran N times, last at T".
- Prefetch may be disabled on SSD systems; if `run_pecmd` returns nothing, say so.
