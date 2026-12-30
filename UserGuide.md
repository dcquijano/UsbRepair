# USB Repair Tool — User Guide

**Developed by Darius Q. Cumpio** · https://github.com/dcquijano/UsbRepair

## Getting Started

1. Launch **USB Repair Tool** from the Start Menu or Desktop shortcut (accept the Administrator UAC prompt).
2. Plug in your USB flash drive or external USB SSD/HDD. The drive list updates automatically (or click **Refresh Drives**).
3. Boot disks, system disks, internal SATA/NVMe drives, and virtual disks are excluded automatically for safety.

## Recommended Troubleshooting Order

1. **Read-Only Scan** — Checks the file system without writing any changes.
2. **Create Disk Image...** — If a drive shows I/O errors, save a raw `.img` backup first (uses two-pass rescue recovery, logs unreadable LBAs to `.badsectors.log`, and writes a SHA-256 checksum).
3. **USB Antivirus... / Unhide Files...** — Opens the dedicated built-in **USB Antivirus** scanner (checks `autorun.inf`, shortcut-virus `.lnk` clones, double extensions, disguised executables, suspicious scripts, EICAR & custom SHA-256 signatures, with optional Windows Defender cross-check and safe quarantine). Then use **Unhide Files...** to skip OS metadata folders (`System Volume Information`, `$RECYCLE.BIN`), flag shortcut clones, and preview every change before applying.
4. **Scan & Fix** — Repairs file-system corruption via Windows Storage APIs (falling back to `chkdsk /f /x` when needed).
5. **Clear Read-Only** — Removes software write protection and tells you if the flash memory has entered permanent hardware read-only mode.
6. **Format Volume... / Wipe Disk...** — Last resort. Choose the file system (`exFAT` recommended for >32 GB drives), optional cluster size, and type the confirmation token (`E:` or `WIPE DISK N`).
7. **Safe Eject** — Flushes, locks, dismounts all volumes on the disk, and ejects the USB drive safely before unplugging.

## Logs, Reports & Updates

* **Audit Log:** Click the audit log link at the bottom of the window to search or inspect `%ProgramData%\UsbRepair\audit.jsonl` (rotated automatically at 10 MB).
* **Diagnostic Report:** Click **Export Report...** to save a `.txt` summary of detected drives and live output.
* **Updates:** Click **Check Updates** to download, SHA-256 verify, and install newer releases from GitHub Releases.

## Uninstalling

Use **Start Menu → USB Repair Tool → Uninstall USB Repair Tool** or **Windows Settings → Apps → Installed Apps**. Downloaded update staging files are removed automatically; audit history is preserved in `%ProgramData%\UsbRepair\`.
