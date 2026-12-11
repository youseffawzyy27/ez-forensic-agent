---
name: persistence-and-usb
description: Find autostart persistence and USB / removable device usage in SYSTEM, SOFTWARE and NTUSER.DAT using run_recmd.
---

# Persistence and USB (Registry)

RECmd runs the **Kroll_Batch.reb** batch file, which already knows the important keys and puts each one
in a `Category`. Start with `run_recmd(category="list")` to see which categories exist in this case.

## Persistence
1. `run_recmd(category="Autoruns")` - Run / RunOnce keys (SOFTWARE and NTUSER.DAT).
2. `run_recmd(category="Services")` if present - look for odd service paths (Temp, AppData, Users).
3. Suspicious = program in a user/temp folder, odd name, or added near the incident time.

## USB / removable devices
1. `run_recmd(category="Devices")` - USBSTOR, USB, MountedDevices, Windows Portable Devices.
2. Note: vendor/product, **serial number**, friendly name, and `LastWriteTimestamp`.
3. `run_recmd(keyword="USBSTOR")` if the category name is different.
4. Link to the user if possible: `run_recmd(keyword="MountPoints2")` (NTUSER.DAT).
5. Optional link to files: `run_mftecmd(...)` or `run_recmd(category="User Activity")` for
   RecentDocs / shell items on drive letters like `E:\`.

## Save a finding when
- an autorun entry points to a non-standard program, or
- a USB storage device is recorded (one finding per device: name + serial + time).

## Do not
- `LastWriteTimestamp` is when the KEY last changed, not always first/last connection. Write it that way.
- Do not guess the drive letter or the user if no row shows it.
