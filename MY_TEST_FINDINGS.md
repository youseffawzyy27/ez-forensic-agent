# My manual findings (to test the agent)

Found by running the EZ Tools myself before running the agent.

| # | What I found | Tool | CSV file + row | Time (UTC) | Did the agent find it? |
|---|--------------|------|----------------|-----------|------------------------|
| 1 | ERASER.EXE ran 2 times | PECmd | output/pecmd/pecmd.csv row 25 | 2015-03-25 15:13:30 | Yes - F-001 (same row) |
| 2 | CCLEANER64.EXE ran 2 times | PECmd | output/pecmd/pecmd.csv row 6 | 2015-03-25 15:15:50 | Yes - F-002 (same row) |
| 3 | Installer "Eraser 6.2.0.2962.exe" in Users\informant\Desktop\Download, deleted (InUse=False) | MFTECmd | output/mftecmd/mft.csv row 98788 | 2015-03-25 14:47:40 | Yes - F-006 (same row) |
| 4 | SanDisk Cruzer Fit USB, serial 4C530012450531101593 | RECmd | output/recmd/recmd.csv row 1668 | 2015-03-23 18:31:10 | Yes - F-005 (same serial, found in the USB key, row 1682) |

Result: the agent found all 4 of my test findings, plus 2 more (F-003 GoogleDriveSync, F-004 Eraser autorun).