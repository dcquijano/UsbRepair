# USB Repair Tool (`UsbRepair`)

**Developed by Darius Q. Cumpio** · Repository: https://github.com/dcquijano/UsbRepair

A shippable Windows utility for diagnosing, rescuing, cleaning, repairing, and safely formatting USB flash drives and external USB SSDs/HDDs. Built on **.NET 10 (`net10.0-windows`)** and the **Windows Storage WMI/CIM subsystem** (`root\Microsoft\Windows\Storage`), with strict safety guards, live hardware identity re-verification, cancellation, and append-only audit logging.

---

## Features & Actions Reference

| Action | Risk Level | What It Does | Underlying Mechanism & Safeguards |
| --- | --- | --- | --- |
| **Refresh Drives** | Safe (Read-Only) | Lists all eligible USB flash drives, external USB SSDs, and USB HDDs with model, size, serial, bus type, disk #, health, and Volume GUID. | Queries `MSFT_Disk` → `MSFT_Partition` → `MSFT_Volume` where `BusType = 7` (`USB`). Excludes boot, system, internal SATA/NVMe/SCSI, and virtual disks via `SafetyGuard`. |
| **Check Updates** | Updater (HTTPS + SHA-256) | Checks GitHub Releases for newer versions, previews release notes, downloads, and installs the upgrade. | Enforces GitHub HTTPS host allowlist and verifies downloaded `.msi` / `.exe` against `SHA256SUMS.txt`; uses `msiexec /i` for installed MSI upgrades or PID-waiting swap for portable `.exe`. |
| **Read-Only Scan** | Safe (Read-Only) | Checks for file-system corruption without writing to the drive. | Invokes `MSFT_Volume.Repair(Scan: true)` (falls back to read-only `chkdsk X:` on FAT32/exFAT). |
| **Scan & Fix** | Repair (Recommended) | Diagnoses and repairs file-system errors with minimal disruption. | Escalates `MSFT_Volume.Repair`: `Scan` → `SpotFix` → `OfflineScanAndFix`, falling back to `chkdsk X: /f /x` (exit codes `0`/`1`/`2`/`3` interpreted strictly; stdin closed so interactive prompts never hang). |
| **Deep Scan (`/r`)** | Intensive Write | Scans for bad sectors and attempts readable sector recovery (may take hours). | Prompts a data-safety warning recommending **Create Disk Image** first, then runs `chkdsk X: /r /x` with full process-tree kill on cancel. |
| **Create Disk Image...** | Data Safety (Read-Only Source) | Creates a sector-by-sector raw image (`.img`) of a failing USB drive before running write-heavy repairs. | Reads `\\.\PhysicalDriveN` in aligned chunks; on I/O errors drops to single-sector rescue with retries, zero-fills unreadable blocks, logs exact bad LBAs to `.badsectors.log`, and checks free space first. |
| **USB Antivirus...** | Security (Built-In + Optional Defender) | Opens the dedicated **USB Antivirus** window to scan for viruses, worms, `autorun.inf`, shortcut-virus `.lnk` clones, double extensions, hidden/disguised PE binaries, suspicious scripts, EICAR, and custom SHA-256 signatures. | Built-in `UsbAntivirusScanner` works even without Windows Defender; supports `Quick`/`FullDeep` modes, optional `MpCmdRun.exe` cross-check, safe `.quarantined` isolation (`manifest.json`), confirmed delete, `SafetyGuard` re-verification, and `audit.jsonl` logging. |
| **Unhide Files...** | Recovery + Preview | Restores user files/folders hidden by USB shortcut viruses without touching OS metadata. | Runs Defender pre-scan first, skips `System Volume Information`, `$RECYCLE.BIN`, other OS folders, and symlinks/reparse points, flags shadowing `.lnk` clones with an opt-in safe delete checkbox, and previews all changes before applying. |
| **Clear Read-Only** | Recovery | Clears software write-protection and detects hardware read-only flash failure. | Invokes `MSFT_Disk.SetAttributes(IsReadOnly: false)` and re-verifies `IsReadOnly` live to distinguish software locks from dead/hardware write-locked NAND. |
| **Safe Eject** | Hardware Safety | Flushes writes and safely prepares the USB drive for removal. | Uses Win32 `FSCTL_LOCK_VOLUME` → `FSCTL_DISMOUNT_VOLUME` → `IOCTL_STORAGE_EJECT_MEDIA` with `SafetyGuard` re-verification and audit logging. |
| **Format Volume...** | Destructive | Permanently erases and reformats the selected USB volume. | Displays model, size, serial, bus type, disk #, and Volume GUID; steers >32 GB drives away from FAT32 to `exFAT`; requires typing the drive letter (`E:` or `DISK N`); never bound to `Enter`; re-verifies hardware identity immediately before calling `MSFT_Volume.Format`. |
| **Wipe Disk...** | Destructive (Full Disk) | Removes all partitions on the physical USB disk, initializes MBR or GPT, creates a fresh primary partition, and formats it. | Requires typing `WIPE DISK N`; re-verifies identity immediately before calling `MSFT_Disk.Clear` → `Initialize` → `CreatePartition` → `MSFT_Volume.Format`. |
| **Cancel Operation** | Control | Immediately aborts the running operation. | Cancels the active `CancellationTokenSource` (cancels WMI observers and calls `process.Kill(entireProcessTree: true)`). |
| **Export Report / Audit Viewer** | Reporting | Exports a technician `.txt` report or opens the built-in searchable `audit.jsonl` viewer. | Captures detected USB inventory, flags, live log output, and clickable JSONL audit history. |

---

## Architecture & Project Descriptions

```text
UsbRepair.sln
├── Directory.Build.props                # Shared product version, nullable, TreatWarningsAsErrors, analyzers
├── src/
│   ├── UsbRepair.Core/                  # Domain logic & Windows OS interop (zero WinForms references)
│   │   ├── Interfaces/
│   │   │   ├── IDriveProvider.cs        # Enumerate disks/volumes and re-locate by stable DriveIdentity
│   │   │   ├── IProcessRunner.cs        # Safe ArgumentList runner with streaming IProgress<string> and tree-kill
│   │   │   ├── IStorageOperations.cs    # Typed Storage CIM operations (Repair, Format, Clear/Initialize)
│   │   │   └── ISafetyAndMediaServices.cs # IMalwareScanner, IUnhideService, IDiskImager, IAuditLogger
│   │   ├── Models/                      # DiskBusType, DriveIdentity, UsbVolumeInfo, AntivirusModels, RepairOutcome, AuditLogEntry
│   │   ├── Safety/
│   │   │   ├── SafetyGuard.cs           # Single source of truth for "is this safe to touch?" & identity verification
│   │   │   └── SafetyGuardOptions.cs    # Production USB-only defaults + explicit test-only VHDX allowlist
│   │   ├── Validation/
│   │   │   └── InputValidator.cs        # Strict ^[A-Z]:$, Volume GUID, volume label, and image path validation
│   │   └── Services/
│   │       ├── WmiDriveProvider.cs      # Maps MSFT_Disk -> MSFT_Partition -> MSFT_Volume; propagates boot/system flags
│   │       ├── WmiStorageOperations.cs  # Direct WMI/CIM InvokeMethod with async ManagementOperationObserver
│   │       ├── ProcessRunner.cs         # ArgumentList, closed stdin, stdout/stderr streaming, process-tree kill
│   │       ├── DefenderMalwareScanner.cs# Locates and invokes MpCmdRun.exe custom scan
│   │       ├── UsbAntivirusScanner.cs   # Built-in standalone USB threat scanner, quarantine & delete engine
│   │       ├── UnhideService.cs         # Scoped hidden/system attribute preview & apply + shortcut-virus detection
│   │       ├── RawDiskImager.cs         # Sector-by-sector imaging with bad-sector zero-fill & LBA logging
│   │       ├── JsonLinesAuditLogger.cs  # Thread-safe append-only JSONL audit log (%ProgramData%\UsbRepair\audit.jsonl)
│   │       ├── GitHubAppUpdater.cs      # HTTPS + SHA-256 verified GitHub Releases updater (MSI upgrade & portable swap)
│   │       └── RepairService.cs         # Orchestrates all workflows with pre-flight SafetyGuard re-verification
│   └── UsbRepair.App/                   # Thin WinForms UI (PerMonitorV2 high DPI, requireAdministrator manifest)
│       ├── app.manifest                 # Requests UAC Administrator elevation before any window opens
│       ├── Assets/UsbRepair.ico         # Multi-resolution (16/32/48/256 px) application icon
│       ├── Presenters/
│       │   ├── IMainView.cs             # Passive view contract enabling unit tests without WinForms handles
│       │   └── MainPresenter.cs         # Async command orchestration, IProgress<string>, CancellationTokenSource
│       └── Views/
│           ├── MainForm.cs              # Passive UI with tooltips, contextual action hint bar, and live log
│           ├── FormatConfirmDialog.cs   # High-friction format/wipe confirmation dialog (never AcceptButton)
│           ├── UnhidePreviewDialog.cs   # Defender pre-scan banner, shortcut alerts, and attribute-change preview
│           ├── UsbAntivirusForm.cs      # Dedicated built-in USB Antivirus scanner, quarantine & report UI
│           └── UpdateAvailableDialog.cs # Release notes, version diff, and SHA-256 verified update confirmation
├── tests/
│   └── UsbRepair.Tests/                 # xUnit unit tests (fakes) + elevated hardware-free VHDX integration test
├── installer/
│   └── UsbRepair.Installer/             # WiX v5 SDK per-machine x64 MSI installer
│       ├── UsbRepair.Installer.wixproj  # MSBuild WiX project (auto-publishes app or consumes pre-published exe)
│       ├── Package.wxs                  # MSI definition: Program Files, Start Menu, Desktop feature, MajorUpgrade
│       ├── Strings.wxl                  # Custom Welcome, License, Custom Setup, and Finish wizard descriptions
│       ├── License.rtf                  # MIT license + data-safety notice shown in the installer wizard
│       └── Assets/                      # Branded MSI wizard Banner.bmp (493x58) and Dialog.bmp (493x312)
├── docs/                                # Website landing & download page (HTML/CSS/JS, served via vercel.json)
├── vercel.json                          # Vercel static deployment config (outputDirectory: docs)
├── scripts/
│   └── publish-and-sign.ps1             # Single-file publish + MSI build + optional SHA-256 signtool signing
└── .github/workflows/                   # Windows CI & GitHub Release workflows
```

---

## Key Data-Safety Guarantees

1. **Two-phase `SafetyGuard`**: Checked once when listing devices and again against a fresh WMI snapshot immediately before every destructive operation—blocking boot disks, system disks, disks with any boot/system partition, `%SystemDrive%`, non-USB buses, and shifted drive letters.
2. **Hardware identity over drive letters**: Targets are tracked by `DiskNumber`, `DiskUniqueId`, `SerialNumber`, and `VolumeGuid` (`\\?\Volume{...}\`), preventing formatting the wrong volume if drive letters shift.
3. **Audit trail**: Every destructive, modifying, cancelled, or SafetyGuard-blocked action is appended to `%ProgramData%\UsbRepair\audit.jsonl` (falling back to `%LocalAppData%\UsbRepair\audit.jsonl`) with UTC timestamp, disk serial, Volume GUID, command summary, and outcome.

---

## Build & Test

```powershell
# Restore, build, and run fast unit tests
dotnet test UsbRepair.sln --filter "Category!=Integration"

# Run hardware-free VHDX integration tests (requires an elevated Administrator PowerShell prompt)
dotnet test UsbRepair.sln --filter "Category=Integration"
```

---

## Release Publish, MSI Installer & Code Signing

The WiX v5 installer produces a standalone per-machine 64-bit MSI (`UsbRepair-1.4.2-win-x64.msi`) that:
- Installs `UsbRepair.exe`, `UserGuide.md`, and `README.md` to `C:\Program Files\UsbRepair\`.
- Adds Start Menu shortcuts for **USB Repair Tool** and **Uninstall USB Repair Tool** (`msiexec.exe /x [ProductCode]`), plus a toggleable **Desktop Shortcut** feature in Custom Setup.
- Enforces a **strict one-time installation restriction per PC**: writes a permanent machine marker (`HKLM\SOFTWARE\UsbRepair\InstallConsumed = 1`), disables Modify and Repair (`ARPNOMODIFY=1`, `ARPNOREPAIR=1`), allows in-place upgrades (`WIX_UPGRADE_DETECTED`) via the built-in **Check Updates** updater, and blocks fresh reinstalls after uninstalling (while keeping Uninstall fully functional via Start Menu or Windows Settings → Apps → Installed Apps).

```powershell
# Publish self-contained single-file UsbRepair.exe + build Windows MSI installer into publish\win-x64\
.\scripts\publish-and-sign.ps1

# Or build the MSI directly (automatically runs dotnet publish for UsbRepair.App)
dotnet build installer\UsbRepair.Installer\UsbRepair.Installer.wixproj -c Release

# Publish, build MSI, and SHA-256 code-sign both UsbRepair.exe and the .msi via signtool.exe
.\scripts\publish-and-sign.ps1 -CertThumbprint "<YOUR_CERT_SHA1>"

# Publish a new versioned GitHub Release automatically via tag push (runs .github/workflows/release.yml)
git tag -a v1.4.2 -m "USB Repair Tool v1.4.2"
git push origin v1.4.2
```

See [CHANGELOG.md](CHANGELOG.md) for version history and release notes.

---

## Author & Credits

- **Developer / Creator:** Darius Q. Cumpio
- **Repository:** https://github.com/dcquijano/UsbRepair

