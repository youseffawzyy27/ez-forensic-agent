# Windows Forensic Report

## 1. Case and scope

- Evidence: Prefetch, $MFT, SYSTEM, SOFTWARE, NTUSER.DAT (exported copies, read only)
- Tools: PECmd, MFTECmd, RECmd (Eric Zimmerman tools) + Python agent
- Findings: 6, each with its source CSV file and row

## 2. Summary

At 10:15 UTC a USB storage device (SanDisk Cruzer Fit) was connected to the system (F-005). Later, a deleted Eraser installer was observed on the user's Desktop\Download folder (F-006). Persistence was established when Eraser added an autorun entry under HKLM\Run (F-004). Eraser.exe was then executed twice, with the last run recorded at 15:13:30 (F-001). Shortly after, CCleaner64.exe ran twice, last seen at 15:15:50 (F-002). Finally, GoogleDriveSync.exe executed twice, last run at 15:21:31 (F-003).

## 3. Findings

| ID | Finding | Time (UTC) | Tool | Source (file + row) |
|----|---------|-----------|------|---------------------|
| F-001 | **Eraser execution** - Eraser.exe executed twice, last run 2015-03-25 15:13:30. Prefetch shows execution; MFT shows installer copy on Desktop (user folder) and program files. | 2015-03-25 15:13:30 | PECmd | `output/pecmd/pecmd.csv` row 25 |
| F-002 | **CCleaner execution** - CCleaner64.exe ran twice, last run 2015-03-25 15:15:50. Potential anti-forensic tool. | 2015-03-25 15:15:50 | PECmd | `output/pecmd/pecmd.csv` row 6 |
| F-003 | **Google Drive sync execution** - GoogleDriveSync.exe ran twice, last run 2015-03-25 15:21:31. MFT shows file in user's AppData folder, indicating user-level execution. | 2015-03-25 15:21:31 | PECmd | `output/pecmd/pecmd.csv` row 26 |
| F-004 | **Eraser autorun persistence** - Eraser added to HKLM\Run for persistence via autorun entry. | 2015-03-25 14:57:31.8334055 | RECmd | `output/recmd/recmd.csv` row 466 |
| F-005 | **USB storage device connection** - USB storage device detected: SerialNumber 4C530012450531101593 (SanDisk Cruzer Fit) recorded in registry at 2015-03-25 10:15:19.6800425. | 2015-03-25 10:15:19.6800425 | RECmd | `output/recmd/recmd.csv` row 1682 |
| F-006 | **Deleted Eraser installer in user folder** - Eraser installer executable found in user informant's Desktop\Download folder, marked as deleted (InUse=False). | 2015-03-25 14:47:40.1253055 | MFTECmd | `output/mftecmd/mft.csv` row 98788 |

## 4. Timeline

- 2015-03-25 10:15:19.6800425 - USB storage device connection (F-005)
- 2015-03-25 14:47:40.1253055 - Deleted Eraser installer in user folder (F-006)
- 2015-03-25 14:57:31.8334055 - Eraser autorun persistence (F-004)
- 2015-03-25 15:13:30 - Eraser execution (F-001)
- 2015-03-25 15:15:50 - CCleaner execution (F-002)
- 2015-03-25 15:21:31 - Google Drive sync execution (F-003)

## 5. Conclusion and limits

The artifacts demonstrate the introduction of a USB storage device, the presence and execution of Eraser (including a persistence mechanism), and the subsequent use of CCleaner and Google Drive sync tools. The evidence does not reveal the purpose of these tools, any data exfiltration, or the origin of the USB device. Further analysis should focus on the contents of the USB device, any files modified or deleted by Eraser, and network activity associated with Google Drive sync.

## Evidence integrity (added automatically)

- Files hashed (SHA-256): 230
- Hashes before and after the run match: **YES**
- Full lists: `output/hashes_before.json`, `output/hashes_after.json`
