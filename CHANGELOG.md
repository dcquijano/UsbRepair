# Changelog

All notable changes to **USB Repair Tool** (developed by **Darius Q. Cumpio**) are documented in this file.

The format follows [Semantic Versioning](https://semver.org/).

## [1.4.2] - 2026-12-30

### USB Repair Tool v1.4.2 — Built-In USB Antivirus, Dedicated Scanner Window, Website & Installer

Feature release adding a standalone built-in USB antivirus engine with its own WinForms UI, safe quarantine, updated MSI installer metadata, and a GitHub Pages product & download website.

#### Added
- **Built-In USB Antivirus Engine (`UsbAntivirusScanner` / `AntivirusModels` / `IUsbAntivirusScanner`)**: Standalone threat scanner built into `UsbRepair.Core` that works even when Windows Defender (`MpCmdRun.exe`) is unavailable or disabled. Detects:
  - Malicious or suspicious `autorun.inf` auto-launch directives on the USB root
  - Shortcut-virus `.lnk` clones (reusing `UnhideService.IsSuspiciousShortcutFile` and detecting shortcuts shadowing hidden/system items)
  - Double-extension disguises (e.g., `Invoice.pdf.exe`, `photo.jpg.vbs`)
  - Hidden/system executables and scripts
  - Disguised Windows PE executables (`MZ`/`PE\0\0` headers inside `.jpg`, `.pdf`, `.doc`, `.txt`, and archive/media extensions)
  - Suspicious script worm and LOLBin heuristics (`.vbs`, `.js`, `.bat`, `.cmd`, `.ps1`, `.hta`, etc.)
  - Standard EICAR verification files matched via SHA-256 hash (no raw EICAR string literal embedded in compiled binaries)
  - Optional custom SHA-256 signatures loaded from `signatures.txt` beside the executable or under `%ProgramData%\UsbRepair\signatures.txt` (`<sha256>|<ThreatName>`)
- **Dedicated USB Antivirus WinForms Window (`UsbAntivirusForm`)**: Opened via the **`USB Antivirus...`** button on the main window (even when 0 USB drives are connected). Includes:
  - Target USB drive selector with **Refresh**, `Quick Scan` / `Full Deep Scan` modes, and optional Windows Defender cross-check checkbox
  - **Start Scan** / **Stop Scan** with live progress bar and cancellation
  - Color-coded verdict banner (`READY`, `SCANNING`, `CLEAN`, `SUSPICIOUS`, `THREATS DETECTED`)
  - Checkable threat list with severity colors, full threat details tab, dark scan log tab, and `.txt` report export
  - **Quarantine Selected** (moves files into `%ProgramData%\UsbRepair\Quarantine\<batch>\` with `.quarantined` extension and `manifest.json`) and confirmed **Delete Selected...**
- **SafetyGuard & Audit Trail Integration (`RepairService`)**: Added `RunAntivirusScanAsync`, `QuarantineThreatsAsync`, and `DeleteThreatsAsync` with live hardware identity re-verification and `audit.jsonl` entries (`AntivirusScan`, `AntivirusQuarantine`, `AntivirusDelete`).
- **Project Website (`docs/`) & GitHub Pages Workflow (`.github/workflows/pages.yml`)**: Responsive static download and documentation site showcasing features, live app & antivirus previews, MSI installer details, SHA-256 verification commands, safety guarantees, changelog, and FAQ.

#### Changed
- Renamed main toolbar button from `Malware Scan` to **`USB Antivirus...`** to open the new dedicated scanner window.
- Updated MSI installer descriptions (`Package.wxs`, `Strings.wxl`) and `UserGuide.md` / `README.md` to cover the built-in USB antivirus scanner and website.

#### Tests
- Added `UsbAntivirusScannerTests` and presenter checks covering detections, custom SHA-256 signatures, EICAR hash matching, quarantine/delete root-boundary guards, Defender verdict elevation, and `UsbAntivirusForm` layout initialization (**98 passing unit tests**).

#### Downloads
- **`UsbRepair-1.4.2-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

## [1.4.1] - 2026-12-21

### USB Repair Tool v1.4.1 — Safe Eject, Repair Fallback & High-DPI Button Clipping Fix

Patch release fixing three real-world bugs discovered in testing on Windows 11.

#### Fixed
- **Safe Eject `Parameter 'access'` Error (`Win32DeviceEjector`)**: Replaced `File.OpenHandle(..., access: 0, ...)` (which throws `ArgumentOutOfRangeException` on .NET 10) with direct `kernel32.dll!CreateFileW(..., dwDesiredAccess: 0, ...)` for `IOCTL_STORAGE_GET_DEVICE_NUMBER`.
- **Safe Eject on Unallocated / 0 B / Unmounted USB Drives (`Win32DeviceEjector`)**: Falls back to OS-level PnP eject (`CM_Request_Device_Eject`) by `DiskNumber` when a USB disk has no mounted drive letter or Volume GUID.
- **`MSFT_Volume.Repair (Scan)` `Unknown` Status (`WmiStorageOperations` / `RepairService` / `RepairModels`)**: Added `VolumeRepairStatus.ScanNotSupported = 14`, logged the raw `Output` code when unrecognized, and automatically falls back to read-only `chkdsk X:` (or `chkdsk X: /f /x` for offline/repair flows) when `MSFT_Volume.Repair` returns `Unknown` or `ScanNotSupported` even with `ReturnValue = 0`.
- **Clipped Button Labels at High DPI (`MainForm`)**: Enabled `AutoSize = true` (`GrowAndShrink`) with padding and `MinimumSize` on header, action bar, and footer buttons so labels like `Check Updates`, `Refresh Drives`, `Read-Only Scan`, `Create Disk Image...`, `Clear Read-Only`, `Format Volume...`, `Export Report...`, and `Cancel Operation` never truncate at 125%–200% Windows scaling.

#### Downloads
- **`UsbRepair-1.4.1-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

## [1.4.0] - 2026-12-21

### USB Repair Tool v1.4.0 — Two-Pass Rescue Imaging, Cluster Size Picker, Authenticode & OEM Fixes

Reliability, imaging, security hardening, and installer polish release.

#### Added
- **Two-Pass Rescue Imaging + SHA-256 Checksum (`RawDiskImager`)**: Fast first pass skips failing sectors quickly, pass 2 retries unreadable sectors with backoff and patches recoveries in place, and completed images record `# ImageSha256:` in `.badsectors.log`.
- **Cluster Size (Allocation Unit Size) Picker (`FormatConfirmDialog`)**: Choose `Default`, `4 KB`, `16 KB`, `32 KB`, `64 KB`, or `128 KB` clusters for both volume formatting and full disk wipes.
- **End-User Guide (`UserGuide.md`)**: Shipped with the MSI installer and wired to `ARPREADME`, plus automatic `%ProgramData%\UsbRepair\Updates` cleanup on uninstall (preserving `audit.jsonl`).
- **Audit Log Rotation & ACL Hardening (`JsonLinesAuditLogger`)**: Rotates logs at 10 MB (keeping up to 5 archives), probes directory writeability with a temp marker instead of leaving an empty `audit.jsonl`, and restricts `%ProgramData%\UsbRepair` ACLs (SYSTEM/Admins FullControl, Users ReadAndExecute).
- **Custom MSI Install Detection & Staging Cleanup (`GitHubAppUpdater`)**: Detects custom MSI install paths via `HKLM\...\Uninstall` `InstallLocation` and prunes stale `v*` update staging directories.

#### Fixed
- **Authenticode PE/MSI Signer Extraction (`Win32AuthenticodeVerifier`)**: Extracts signer subject and thumbprint directly from `WinVerifyTrust` state data (`WTHelperProvDataFromStateData` / `WTHelperGetProvSignerFromChain` / `WTHelperGetProvCertFromChain`) instead of `X509CertificateLoader.LoadCertificateFromFile`; verified against `kernel32.dll`.
- **OEM Console Encoding on .NET 10 (`ProcessRunner`)**: Registered `CodePagesEncodingProvider.Instance` so Windows OEM code page decoding works instead of falling back to UTF-8.
- **Single WMI + BitLocker Snapshot (`RepairService`)**: Eliminated duplicate full storage WMI enumerations in `CreateDiskImageAsync` and `SafeEjectAsync`.
- **Multi-Slot Card Reader Safety (`Win32DeviceEjector`)**: Only promotes `CM_Request_Device_Eject` to the parent USB bridge when it has a single child device.
- **FAT32 Label Byte Length & Chained Symlinks (`InputValidator`)**: Enforces FAT32's 11-byte OEM label limit and follows chained symlinks up to 8 hops.
- **Shortcut-Virus Detection (`UnhideService`)**: Added `explorer.exe` shortcut target detection markers.

#### Tests
- Expanded automated suite to **90 passing unit tests** (including real `kernel32.dll` signer/thumbprint extraction, two-pass rescue + SHA-256 verification, audit rotation, and `explorer.exe` shortcut detection).

#### Downloads
- **`UsbRepair-1.4.0-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

## [1.3.0] - 2026-12-21

### USB Repair Tool v1.3.0 — Data-Safety Hardening, Updater Security & Reliability Overhaul

Comprehensive data-safety, security, reliability, and UX hardening release.

#### Security
- **Validated Redirects & Bounded Downloads (`GitHubAppUpdater`)**: Disabled `AllowAutoRedirect` and validated every redirect hop against the GitHub HTTPS host allowlist before connecting; capped release JSON (`2 MiB`) and `SHA256SUMS.txt` (`256 KiB`) downloads.
- **Secure Update Staging & TOCTOU Protection**: Moved updater staging out of shared `%TEMP%` to ACL-restricted `%ProgramData%\UsbRepair\Updates` (with `%LocalAppData%` fallback) and re-verified SHA-256 right before launch.
- **Authenticode Revocation & Signer Pinning**: Enabled full-chain revocation checks (with offline cache-only fallback) and added optional publisher certificate thumbprint pinning.
- **Full System Paths for Elevated Processes**: Invoked `chkdsk.exe` and `explorer.exe` via explicit Windows system paths (with `ArgumentList` for Explorer) to prevent `PATH` hijacking.
- **CI/CD & Signing Hardening**: Eliminated `${{ ... }}` interpolation inside PowerShell scripts in `release.yml`, enforced tag-vs-`Directory.Build.props` version parity, filtered MSI staging by version, and imported PFX certificates temporarily into `Cert:\CurrentUser\My` instead of passing `-p` on the `signtool` command line.
- **Symlink/Reparse Ancestor Checks (`UnhideService`)**: Re-verifies ancestor directories for reparse points before modifying attributes or deleting flagged `.lnk` clones.

#### Fixed
- **Incomplete Disk Image Safety (`RawDiskImager`)**: Early EOF (`0` bytes read) or `offset != totalBytes` now fails explicitly with an `INCOMPLETE IMAGE` warning instead of reporting success.
- **Resume Source Verification**: `.badsectors.log` now records `# DiskUniqueId:` and `# SerialNumber:` and refuses to resume if source, unique ID, total size, or sector size mismatches.
- **Short Reads & Disconnect Handling**: Keeps offsets sector-aligned on unaligned short reads, aborts cleanly on device-disconnect Win32 errors instead of flooding the bad-sector log, checks the FAT32 4 GB single-file limit, and locks all mounted sibling volumes on whole-disk imaging.
- **Same-Disk Imaging Guard (`InputValidator`)**: Now blocks extended-length paths (`\\?\X:\`), loopback admin shares (`\\localhost\X$\`), symlinks/junctions, and sibling partitions on the same physical disk.
- **Deep Scan Without Drive Letter (`RepairService`)**: Returns a clean failure instead of throwing an unhandled `ArgumentException`.
- **Safe Drive Selection (`MainForm`)**: No longer auto-selects a different USB drive when the previously selected drive disconnects.
- **Program Files Prefix & Portable Swap Rollback (`GitHubAppUpdater`)**: Required a trailing directory separator in `IsInstalledUnderProgramFiles` and fixed portable self-update rollback to restore `.bak` on mid-copy failures.
- **WMI Async Race & Disposal (`WmiStorageOperations`)**: Synchronized `resultObject` with `Interlocked.Exchange`, waited briefly for WMI cancellation unwind before disposing, and disposed unmatched WMI results.
- **Defender Status & Version Sorting (`DefenderMalwareScanner`)**: Mapped exit code `2` to `ThreatsDetected` (instead of assuming remediation) and sorted Defender Platform versions using `Version.TryParse`.
- **`SpotFix` Escalation & `PartitionNumber` Guard**: Escalates `SpotFix` returning `NeedOfflineScanAndFix` to `OfflineScanAndFix`, checks `PartitionNumber` when `VolumeGuid` is missing, and honors `AllowFat32Over32GbOverride` consistently on disk wipes.

#### Improved
- **Multi-Volume Safe Eject (`Win32DeviceEjector`)**: Flushes, locks, and dismounts all sibling volumes on the disk and attempts `CM_Request_Device_Eject` PnP eject for USB SSDs/HDDs, with cancel-aware wait handling.
- **Subfolder & Header-Aware Shortcut Detection (`UnhideService`)**: Scans subfolders for shortcut-virus `.lnk` clones and inspects Shell Link headers/targets to cut false positives on benign shortcuts.
- **Console OEM Encoding (`ProcessRunner`)**: Decodes Windows console output using the system OEM code page with UTF-8 fallback.
- **App Lifecycle & UI Polish**: Added single-instance `Mutex` and global crash logging (`%LocalAppData%\UsbRepair\crash.log`), deferred form close until active cancel finishes, filtered `WM_DEVICECHANGE` to volume/device-interface arrival & removal, capped `_logBox` size, preserved focused button hints on `MouseLeave`, added whole-disk vs. single-volume imaging prompt, made `AuditLogViewerDialog` load asynchronously with double-click detail/clipboard view, and disposed custom `Font` instances across forms/dialogs.
- **Code Quality & Tests**: Extracted shared `WmiPropertyReader`, added XPlat code coverage upload in CI, and expanded unit tests to **86 passing tests** (including `DialogsAndSecurityTests`, incomplete/mismatched imaging tests, redirect blocking, and signer pinning).

#### Downloads
- **`UsbRepair-1.3.0-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

## [1.2.0] - 2026-12-12

### USB Repair Tool v1.2.0 — Auto-Detect, Safe Eject, Resumable Imaging & Audit Viewer

Major reliability, security, and technician-workflow upgrade.

#### Added
- **Automatic USB Plug/Unplug Detection**: Handles Win32 `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL` / `DBT_DEVICEREMOVECOMPLETE`) with 600 ms debounce so the USB drive list refreshes automatically while idle.
- **Volume-Locked Resumable Disk Imaging + Speed/ETA**: `RawDiskImager` acquires best-effort `FSCTL_LOCK_VOLUME` during reads, displays live `MB/s` throughput and ETA, writes `# LastCompletedOffset:` checkpoints, and lets you resume interrupted images cleanly.
- **BitLocker Detection**: Queries `Win32_EncryptableVolume` (`root\CIMV2\Security\MicrosoftVolumeEncryption`) and surfaces a clear `SafetyGuard` message if a volume is BitLocker-locked before running scan/unhide.
- **Clear Software Read-Only (`Clear Read-Only`)**: Calls `MSFT_Disk.SetAttributes(IsReadOnly: false)` and re-checks the disk to distinguish software write-protection from hardware write-locked/failing NAND flash.
- **Safe Eject (`Safe Eject`)**: Flushes, locks (`FSCTL_LOCK_VOLUME`), dismounts (`FSCTL_DISMOUNT_VOLUME`), and ejects (`IOCTL_STORAGE_EJECT_MEDIA`) USB drives via Win32 IOCTLs with audit logging.
- **Opt-In Deletion of Flagged Shortcut-Virus `.lnk` Clones**: `UnhidePreviewDialog` adds an opt-in checkbox to safely delete confirmed shadowing `.lnk` clones (logged to `audit.jsonl`) without risking double-clicks in Explorer.
- **Authenticode Signature Verification (`WinVerifyTrust`) + CI Signing Hooks**: `GitHubAppUpdater` validates Authenticode signatures via `wintrust.dll` alongside `SHA256SUMS.txt` (rejecting tampered/untrusted signatures immediately), and `.github/workflows/release.yml` supports optional `SIGNING_PFX_BASE64` / `SIGNING_PFX_PASSWORD` secrets.
- **Technician Tools & Visual Status**: Added **Export Report...** (`.txt` diagnostic report), a clickable **Audit Log Viewer** dialog (`AuditLogViewerDialog`) with instant search filtering, free-space capacity display, and subtle health/Read-Only/BitLocker/RAW row tints.
- **MSI Finish Launch Option**: Added a **Launch USB Repair Tool** checkbox on the MSI Finish dialog (`WixShellExec`).
- **Expanded Tests**: 71 unit tests plus expanded VHDX integration tests covering `ClearReadOnly`, dirty-volume repair (`fsutil dirty set`), and `WipeAndFormatDiskAsync`.

#### Improved
- **Off-Thread WMI Discovery**: Wrapped `WmiStorageOperations` scope connection and WMI object lookups in `Task.Run(..., ct)` so stalling USB controllers cannot block the UI thread.

#### Downloads
- **`UsbRepair-1.2.0-win-x64.msi`** — Windows 10/11 (64-bit) MSI installer.
- **`UsbRepair.exe`** — Portable self-contained single-file 64-bit Windows executable.
- **`SHA256SUMS.txt`** — SHA-256 checksums for verifying download integrity.

**Developed by Darius Q. Cumpio**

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
