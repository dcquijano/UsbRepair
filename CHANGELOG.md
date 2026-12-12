# Changelog

All notable changes to **USB Repair Tool** (developed by **Darius Q. Cumpio**) are documented in this file.

The format follows [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-12

### USB Repair Tool v1.1.0 — Built-In Verified Auto-Updater

Feature release adding a built-in GitHub Releases updater with mandatory SHA-256 integrity verification and seamless MSI/portable upgrades.

#### Added
- **Built-In Updater (`Check Updates` + Startup Check)**: Queries `https://api.github.com/repos/dcquijano/UsbRepair/releases/latest` over HTTPS, compares semantic versions against the running app, and notifies non-intrusively in the log when a newer version is available.
- **Cryptographic SHA-256 Verification (`GitHubAppUpdater`)**: Enforces a strict GitHub HTTPS host allowlist and verifies every downloaded `.msi` / `.exe` against `SHA256SUMS.txt` before launch (automatically deleting any tampered or unverified payload).
- **Update Confirmation Dialog (`UpdateAvailableDialog`)**: Shows installed vs. latest version, release title, update method (`MSI In-Place Upgrade` vs. `Portable Self-Update`), security guarantee, and scrollable release notes.
- **Dual Update Modes**: Automatically runs `msiexec.exe /i "<msi>" /qb` for Program Files MSI installations and a safe PID-waiting swap script (with `.bak` rollback) for portable `UsbRepair.exe` launches.
- **In-Place MSI Upgrade Support**: Updated `Package.wxs` launch condition (`Installed OR WIX_UPGRADE_DETECTED OR NOT PREVIOUSLY_INSTALLED`) so active installations upgrade cleanly via the built-in updater while post-uninstall reinstalls remain strictly blocked.

#### Downloads
- **`UsbRepair-1.1.0-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

## [1.0.1] - 2026-12-12

### USB Repair Tool v1.0.1 — UI Layout Clipping & Tooltip Fix

Patch release fixing right-edge window clipping and overlapping button tooltips reported on Windows high-DPI displays.

#### Fixed
- **Prevented Horizontal Layout Overflow**: Explicitly constrained the main `TableLayoutPanel` column to `100%` width and gave the contextual action description bar (`Height = 44`), selected-drive identity bar, and header title fixed heights with word wrapping / ellipsis so hovering long button descriptions never pushes `Refresh Drives`, `Cancel Operation`, or the footer credit off the right edge of the window.
- **Removed Obstructing Tooltips Over the Description Bar**: Action toolbar buttons now update the dedicated wrapped description bar directly below the toolbar without spawning a wide single-line popup tooltip on top of it; remaining tooltips wrap cleanly at 62 characters per line.
- **Fixed Footer Credit Alignment**: Placed the audit log path and `v1.0.1 · Developed by Darius Q. Cumpio` into a dedicated `100%` / `AutoSize` sub-row so the author credit never clips at any supported window width.
- **Added WinForms Layout Regression Test**: Added `MainFormLayoutTests` verifying all right-edge controls remain inside `ClientSize` at both default (`1080×740`) and minimum (`920×640`) window sizes.

#### Downloads
- **`UsbRepair-1.0.1-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

## [1.0.0] - 2026-12-12

### USB Repair Tool v1.0.0 — Safe Windows Storage API Diagnostics, Rescue Imaging & MSI Installer

Initial production release of **USB Repair Tool**, a native **.NET 10 (`net10.0-windows`)** WinForms utility engineered for safe USB flash drive and external USB SSD/HDD diagnostics, imaging, malware pre-scanning, scoped file recovery, repair, and formatting.

#### Highlights
- **Reliable USB Bus Detection (`BusType = 7`)**: Queries `root\Microsoft\Windows\Storage` (`MSFT_Disk` → `MSFT_Partition` → `MSFT_Volume`) so USB SSDs and external HDDs that report as `Fixed` in `DriveInfo` are properly discovered.
- **Two-Phase `SafetyGuard` & Stable Hardware Identity**: Tracks drives by `DiskNumber`, `DiskUniqueId`, `SerialNumber`, and `VolumeGuid` (`\\?\Volume{...}\`) instead of ephemeral drive letters. Excludes boot disks, system disks, disks hosting any boot/system partition, `%SystemDrive%`, and non-USB buses—re-verifying live immediately before every destructive operation.
- **Windows Storage APIs First**: Invokes `MSFT_Volume.Repair` (`Scan` → `SpotFix` → `OfflineScanAndFix`), `MSFT_Volume.Format`, and `MSFT_Disk.Clear` + `Initialize` + `CreatePartition` directly via WMI/CIM, falling back to `chkdsk.exe` with strict exit-code logic (`0`/`1`/`2`/`3`), `ArgumentList`, closed stdin, and full process-tree kill on cancel.
- **Data-Safety Toolkit**:
  - **Sector-by-Sector Disk Imaging**: Drops to single-sector rescue on I/O errors, zero-fills unreadable blocks, and writes an LBA bad-sector log (`.badsectors.log`).
  - **Defender Malware Pre-Scan**: Runs `MpCmdRun.exe -Scan -ScanType 3 -File X:\` before unhiding files.
  - **Scoped Unhide with Preview**: Skips `System Volume Information`, `$RECYCLE.BIN`, other OS folders, and symlinks/reparse points; flags shortcut-virus `.lnk` clones; previews all changes before applying.
  - **High-Friction Format & Wipe Dialogs**: Shows model, size, serial, bus type, disk #, and Volume GUID; steers >32 GB drives away from FAT32 to `exFAT`; requires typed confirmation (`E:` or `WIPE DISK N`); never bound to `Enter`.
  - **Append-Only JSONL Audit Log**: Records UTC timestamp, disk serial, Volume GUID, command summary, and outcome (`%ProgramData%\UsbRepair\audit.jsonl`).
- **In-App Descriptions & High-DPI UI**: Passive WinForms UI (`PerMonitorV2`, `app.manifest` UAC `requireAdministrator`) with hover tooltips and a live contextual action description bar.
- **Windows x64 MSI Installer (`UsbRepair-1.0.0-win-x64.msi`)**:
  - Self-contained single-file binary (no separate .NET runtime required) with custom multi-resolution icon and branded WiX v5 wizard.
  - Installs to `C:\Program Files\UsbRepair\` with Start Menu launch & **Uninstall USB Repair Tool** shortcuts plus a toggleable Desktop shortcut.
  - Enforces a **strict one-time-per-PC installation restriction** (`HKLM\SOFTWARE\UsbRepair\InstallConsumed`, `ARPNOMODIFY=1`, `ARPNOREPAIR=1`).
- **Verification**: 59 automated unit tests + elevated hardware-free VHDX integration test suite.

#### Downloads
- **`UsbRepair-1.0.0-win-x64.msi`** — Recommended Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**
