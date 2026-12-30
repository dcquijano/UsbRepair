using System.Reflection;
using System.Security.Principal;
using UsbRepair.App.Presenters;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;

namespace UsbRepair.App.Views;

/// <summary>
/// Thin passive WinForms view. All business logic, safety verification, and cancellation
/// live in <see cref="MainPresenter"/> and <see cref="RepairService"/>.
/// </summary>
public sealed class MainForm : Form, IMainView
{
    private readonly ListView _drivesListView;
    private readonly Label _detailsLabel;
    private readonly Label _actionDescriptionLabel;
    private readonly ToolTip _toolTip;
    private readonly TextBox _logBox;
    private readonly ProgressBar _progressBar;
    private readonly Label _statusLabel;
    private readonly LinkLabel _auditPathLink;
    private readonly System.Windows.Forms.Timer _deviceChangeDebounceTimer;

    private readonly Button _refreshButton;
    private readonly Button _checkUpdatesButton;
    private readonly Button _scanFixButton;
    private readonly Button _scanOnlyButton;
    private readonly Button _deepScanButton;
    private readonly Button _imageButton;
    private readonly Button _malwareScanButton;
    private readonly Button _unhideButton;
    private readonly Button _clearReadOnlyButton;
    private readonly Button _safeEjectButton;
    private readonly Button _formatButton;
    private readonly Button _wipeButton;
    private readonly Button _exportReportButton;
    private readonly Button _cancelButton;
    private readonly Button _clearLogButton;

    private const int WmDeviceChange = 0x0219;
    private const int DbtDeviceArrival = 0x8000;
    private const int DbtDeviceRemoveComplete = 0x8004;
    private const int DbtDevTypVolume = 0x00000002;
    private const int DbtDevTypDeviceInterface = 0x00000005;
    private const int MaxLogCharacters = 250_000;
    private const int LogTrimToCharacters = 125_000;

    private const string DefaultActionHint =
        "Hover or focus any action button for details. USB drives auto-refresh on plug-in/removal. For drives with I/O errors, use 'Create Disk Image...' first.";

    private MainPresenter? _presenter;
    private IReadOnlyList<UsbVolumeInfo> _displayedVolumes = [];
    private readonly List<Font> _ownedFonts = [];
    private string _focusedDescription = DefaultActionHint;
    private bool _allowSilentExitForUpdate;
    private bool _closeWhenIdle;

    public MainForm()
    {
        var appVersion = GetAppDisplayVersion();
        Text = $"USB Repair Tool v{appVersion} — Storage API Diagnostics & Recovery";
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1080, 740);
        MinimumSize = new Size(920, 640);
        Font = TrackFont(new Font("Segoe UI", 9.5f));
        TryApplyEmbeddedAppIcon();

        _toolTip = new ToolTip
        {
            AutoPopDelay = 12000,
            InitialDelay = 350,
            ReshowDelay = 150,
            ShowAlways = true,
        };

        _deviceChangeDebounceTimer = new System.Windows.Forms.Timer { Interval = 600 };
        _deviceChangeDebounceTimer.Tick += async (_, _) =>
        {
            _deviceChangeDebounceTimer.Stop();
            await InvokePresenterAsync(p => p.OnDeviceTopologyChangedAsync()).ConfigureAwait(true);
        };

        var mainLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ColumnCount = 1,
            RowCount = 7,
        };
        mainLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Header
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));  // USB Drive list
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Selected Drive identity bar
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Action buttons
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Contextual action description bar
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 64));  // Live output log
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Progress + status + cancel

        // Row 0: Header
        var headerPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 4,
            RowCount = 1,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var titleLabel = new Label
        {
            Text = "USB Storage Devices (Detected by BusType = USB; Boot/System Disks Excluded)",
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            Dock = DockStyle.Fill,
            AutoSize = false,
            AutoEllipsis = true,
            Height = 28,
            TextAlign = ContentAlignment.MiddleLeft,
        };

        var elevated = IsRunningAsAdministrator();
        var adminBadge = new Label
        {
            Text = elevated ? "Elevated: Administrator" : "Not Elevated (Limited)",
            ForeColor = elevated ? Color.DarkGreen : Color.DarkRed,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            AutoSize = true,
            Anchor = AnchorStyles.Right,
            Padding = new Padding(8, 4, 10, 0),
        };

        _checkUpdatesButton = new Button
        {
            Text = "Check Updates",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(105, 30),
            Padding = new Padding(8, 2, 8, 2),
            Margin = new Padding(0, 0, 6, 0),
        };
        _checkUpdatesButton.Click += async (_, _) => await InvokePresenterAsync(p => p.OnCheckUpdatesClickedAsync()).ConfigureAwait(true);
        AttachDescription(
            _checkUpdatesButton,
            "[Updater] Checks GitHub Releases for a newer version of USB Repair Tool, verifies its SHA-256 checksum against SHA256SUMS.txt, and installs the upgrade.");

        _refreshButton = new Button
        {
            Text = "Refresh Drives",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(105, 30),
            Padding = new Padding(8, 2, 8, 2),
        };
        _refreshButton.Click += async (_, _) => await InvokePresenterAsync(p => p.OnRefreshClickedAsync()).ConfigureAwait(true);
        AttachDescription(
            _refreshButton,
            "[Discovery] Re-queries Windows Storage WMI (BusType = USB) for connected USB flash drives, external SSDs, and HDDs. Boot, system, and internal disks are excluded.");

        headerPanel.Controls.Add(titleLabel, 0, 0);
        headerPanel.Controls.Add(adminBadge, 1, 0);
        headerPanel.Controls.Add(_checkUpdatesButton, 2, 0);
        headerPanel.Controls.Add(_refreshButton, 3, 0);
        mainLayout.Controls.Add(headerPanel, 0, 0);

        // Row 1: Drives ListView
        _drivesListView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            MultiSelect = false,
            HideSelection = false,
            GridLines = true,
        };
        _drivesListView.Columns.Add("Drive", 65);
        _drivesListView.Columns.Add("Disk #", 60);
        _drivesListView.Columns.Add("Model", 210);
        _drivesListView.Columns.Add("Size", 95);
        _drivesListView.Columns.Add("FS", 75);
        _drivesListView.Columns.Add("Label", 110);
        _drivesListView.Columns.Add("Bus", 65);
        _drivesListView.Columns.Add("Serial", 145);
        _drivesListView.Columns.Add("Health", 80);
        _drivesListView.Columns.Add("Volume GUID", 240);
        _drivesListView.SelectedIndexChanged += (_, _) => UpdateSelectionDetails();
        mainLayout.Controls.Add(_drivesListView, 0, 1);

        // Row 2: Selected drive identity summary (fixed height + AutoEllipsis so long GUIDs never widen layout)
        _detailsLabel = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = false,
            AutoEllipsis = true,
            Height = 28,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(6, 0, 6, 0),
            Margin = new Padding(0, 6, 0, 6),
            BackColor = SystemColors.ControlLight,
            Text = "Select a USB volume to view verified hardware identity.",
        };
        mainLayout.Controls.Add(_detailsLabel, 0, 2);

        // Row 3: Action buttons (grouped; Format/Wipe clearly separated and NEVER AcceptButton)
        var actionBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(0, 2, 0, 8),
        };

        _scanFixButton = CreateActionButton(
            "Scan && Fix",
            115,
            "[Repair — Recommended] Uses Windows Storage API (Scan -> SpotFix -> OfflineScanAndFix) with automatic chkdsk /f /x fallback on FAT32/exFAT to repair file system corruption.",
            async () => await InvokePresenterAsync(p => p.OnScanClickedAsync(RepairMode.ScanAndFix)).ConfigureAwait(true));
        _scanOnlyButton = CreateActionButton(
            "Read-Only Scan",
            125,
            "[Safe / Read-Only] Checks for file system errors without writing to the USB drive. Recommended initial diagnostic on suspect drives.",
            async () => await InvokePresenterAsync(p => p.OnScanClickedAsync(RepairMode.ScanOnly)).ConfigureAwait(true));
        _deepScanButton = CreateActionButton(
            "Deep Scan (/r)",
            115,
            "[Intensive Recovery] Runs chkdsk /r /x to locate bad sectors and recover readable data. Can run for hours and writes to disk — create a disk image first on failing flash media.",
            async () => await InvokePresenterAsync(p => p.OnScanClickedAsync(RepairMode.DeepBadSectorRecovery)).ConfigureAwait(true));
        _imageButton = CreateActionButton(
            "Create Disk Image...",
            145,
            "[Data Safety] Creates a sector-by-sector raw backup (.img) before risky repairs. Drops to single-sector rescue on I/O errors, zero-fills unreadable blocks, and writes an LBA bad-sector log.",
            async () => await InvokePresenterAsync(p => p.OnImageClickedAsync()).ConfigureAwait(true));
        _malwareScanButton = CreateActionButton(
            "USB Antivirus...",
            122,
            "[Antivirus] Opens the dedicated built-in USB Antivirus window to detect autorun.inf worms, shortcut viruses, hidden/disguised executables, suspicious scripts, EICAR & SHA-256 signatures — with optional Windows Defender cross-check, quarantine, and report export.",
            () =>
            {
                _presenter?.OnOpenAntivirusClicked();
                return Task.CompletedTask;
            });
        _unhideButton = CreateActionButton(
            "Unhide Files...",
            115,
            "[Recovery + Preview] Runs Defender pre-scan first, flags suspicious shortcut-virus .lnk clones (with optional safe deletion), skips OS folders (System Volume Information, $RECYCLE.BIN), and previews all changes before applying.",
            async () => await InvokePresenterAsync(p => p.OnUnhideClickedAsync()).ConfigureAwait(true));
        _clearReadOnlyButton = CreateActionButton(
            "Clear Read-Only",
            122,
            "[Recovery] Clears the software Read-Only flag via MSFT_Disk.SetAttributes(IsReadOnly=false) and verifies whether hardware/firmware still locks the drive.",
            async () => await InvokePresenterAsync(p => p.OnClearReadOnlyClickedAsync()).ConfigureAwait(true));
        _safeEjectButton = CreateActionButton(
            "Safe Eject",
            95,
            "[Hardware Safety] Locks, flushes, dismounts, and ejects the selected USB drive via Win32 storage IOCTLs so you can safely unplug it.",
            async () => await InvokePresenterAsync(p => p.OnSafeEjectClickedAsync()).ConfigureAwait(true));

        _formatButton = CreateActionButton(
            "Format Volume...",
            130,
            "[Destructive] Permanently erases all data on the selected volume via MSFT_Volume.Format. Requires typing the drive letter to confirm and steers >32 GB drives to exFAT.",
            async () => await InvokePresenterAsync(p => p.OnFormatClickedAsync()).ConfigureAwait(true));
        _formatButton.ForeColor = Color.DarkRed;

        _wipeButton = CreateActionButton(
            "Wipe Disk...",
            105,
            "[Destructive — Full Disk] Clears all partitions on the physical USB disk (MSFT_Disk.Clear), reinitializes MBR/GPT, creates a fresh partition, and formats it. Requires typing WIPE DISK N.",
            async () => await InvokePresenterAsync(p => p.OnWipeClickedAsync()).ConfigureAwait(true));
        _wipeButton.ForeColor = Color.DarkRed;

        actionBar.Controls.AddRange(
        [
            _scanFixButton,
            _scanOnlyButton,
            _deepScanButton,
            _imageButton,
            _malwareScanButton,
            _unhideButton,
            _clearReadOnlyButton,
            _safeEjectButton,
            _formatButton,
            _wipeButton,
        ]);
        mainLayout.Controls.Add(actionBar, 0, 3);

        // Row 4: Contextual action description bar (fixed 2-line height, wraps cleanly inside form width without pushing layout)
        _actionDescriptionLabel = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = false,
            Height = 44,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 4, 8, 4),
            Margin = new Padding(0, 0, 0, 8),
            BackColor = SystemColors.Info,
            ForeColor = SystemColors.InfoText,
            BorderStyle = BorderStyle.FixedSingle,
            Text = DefaultActionHint,
        };
        mainLayout.Controls.Add(_actionDescriptionLabel, 0, 4);

        // Row 5: Live log panel
        var logGroup = new GroupBox
        {
            Text = "Operation Output",
            Dock = DockStyle.Fill,
            Padding = new Padding(8),
        };
        _logBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = TrackFont(new Font("Consolas", 9f)),
            BackColor = Color.FromArgb(24, 24, 27),
            ForeColor = Color.FromArgb(228, 228, 231),
        };
        logGroup.Controls.Add(_logBox);
        mainLayout.Controls.Add(logGroup, 0, 5);

        // Row 6: Footer (progress, status, export, clear, cancel, clickable audit log, credit)
        var footer = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 5,
            RowCount = 2,
            AutoSize = true,
            Margin = new Padding(0, 8, 0, 0),
        };
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 190));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _statusLabel = new Label
        {
            Text = "Ready.",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
        };

        _progressBar = new ProgressBar
        {
            Dock = DockStyle.Fill,
            Height = 22,
            Style = ProgressBarStyle.Continuous,
            Minimum = 0,
            Maximum = 100,
        };

        _exportReportButton = new Button
        {
            Text = "Export Report...",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(100, 30),
            Padding = new Padding(8, 2, 8, 2),
            Margin = new Padding(6, 0, 4, 0),
        };
        _exportReportButton.Click += (_, _) => _presenter?.OnExportReportClicked();
        AttachDescription(
            _exportReportButton,
            "Exports the detected USB drive summary and full operation output log to a plain-text technician report (.txt).");

        _clearLogButton = new Button
        {
            Text = "Clear Log",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(78, 30),
            Padding = new Padding(8, 2, 8, 2),
            Margin = new Padding(0, 0, 4, 0),
        };
        _clearLogButton.Click += (_, _) => ClearLog();
        AttachDescription(
            _clearLogButton,
            "Clears the on-screen log output. The persistent JSONL audit log file on disk is never cleared.");

        _cancelButton = new Button
        {
            Text = "Cancel Operation",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(115, 30),
            Padding = new Padding(10, 2, 10, 2),
            Enabled = false,
            BackColor = Color.Firebrick,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
        };
        _cancelButton.Click += (_, _) => _presenter?.OnCancelClicked();
        AttachDescription(
            _cancelButton,
            "Immediately cancels the active operation and kills any running child process tree (such as chkdsk.exe or MpCmdRun.exe).");

        _auditPathLink = new LinkLabel
        {
            Text = "Audit log: (initializing)",
            Dock = DockStyle.Fill,
            AutoSize = false,
            AutoEllipsis = true,
            Height = 20,
            TextAlign = ContentAlignment.MiddleLeft,
            LinkColor = Color.FromArgb(22, 62, 128),
            Font = TrackFont(new Font(Font.FontFamily, 8.5f)),
            Margin = new Padding(0, 2, 8, 0),
        };
        _auditPathLink.LinkClicked += (_, _) => _presenter?.OnOpenAuditLogClicked();
        AttachDescription(
            _auditPathLink,
            "Click to open the built-in Audit Log Viewer and inspect every recorded destructive or SafetyGuard-blocked action.");

        var creditLabel = new Label
        {
            Text = $"v{appVersion} · Developed by Darius Q. Cumpio",
            AutoSize = true,
            ForeColor = SystemColors.ControlDarkDark,
            Font = TrackFont(new Font(Font.FontFamily, 8.5f, FontStyle.Italic)),
            Anchor = AnchorStyles.Right,
            Margin = new Padding(8, 2, 0, 0),
        };
        _toolTip.SetToolTip(creditLabel, $"USB Repair Tool v{appVersion}\nDeveloped by Darius Q. Cumpio\nhttps://github.com/dcquijano/UsbRepair");

        var metaRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 0),
        };
        metaRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        metaRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        metaRow.Controls.Add(_auditPathLink, 0, 0);
        metaRow.Controls.Add(creditLabel, 1, 0);

        footer.Controls.Add(_statusLabel, 0, 0);
        footer.Controls.Add(_progressBar, 1, 0);
        footer.Controls.Add(_exportReportButton, 2, 0);
        footer.Controls.Add(_clearLogButton, 3, 0);
        footer.Controls.Add(_cancelButton, 4, 0);
        footer.Controls.Add(metaRow, 0, 1);
        footer.SetColumnSpan(metaRow, 5);
        mainLayout.Controls.Add(footer, 0, 6);

        Controls.Add(mainLayout);

        // CRITICAL: Never bind Format/Wipe or any destructive action to Enter.
        AcceptButton = null;

        Shown += async (_, _) => await InvokePresenterAsync(p => p.OnLoadAsync()).ConfigureAwait(true);
        FormClosing += OnMainFormClosing;
    }

    public void AttachPresenter(MainPresenter presenter)
    {
        ArgumentNullException.ThrowIfNull(presenter);
        _presenter = presenter;
    }

    public UsbVolumeInfo? SelectedVolume =>
        _drivesListView.SelectedItems.Count > 0
            ? _drivesListView.SelectedItems[0].Tag as UsbVolumeInfo
            : null;

    public IReadOnlyList<UsbVolumeInfo> DisplayedVolumes => _displayedVolumes;

    public string CurrentLogText => _logBox.Text;

    public void SetVolumes(IReadOnlyList<UsbVolumeInfo> volumes)
    {
        _displayedVolumes = volumes;
        var previousIdentity = SelectedVolume?.ToIdentity();

        _drivesListView.BeginUpdate();
        _drivesListView.Items.Clear();

        ListViewItem? itemToReselect = null;
        foreach (var vol in volumes)
        {
            var sizeDisplay = vol.VolumeFreeBytes is { } free
                ? $"{UsbVolumeInfo.FormatBytes(vol.EffectiveSizeBytes)} ({UsbVolumeInfo.FormatBytes(free)} free)"
                : UsbVolumeInfo.FormatBytes(vol.EffectiveSizeBytes);

            var statusDisplay = BuildHealthStatusDisplay(vol);

            var item = new ListViewItem(vol.DriveSelector ?? "(None)") { Tag = vol };
            item.SubItems.Add(vol.DiskNumber.ToString(System.Globalization.CultureInfo.InvariantCulture));
            item.SubItems.Add(vol.EffectiveModel);
            item.SubItems.Add(sizeDisplay);
            item.SubItems.Add(vol.FileSystem);
            item.SubItems.Add(vol.FileSystemLabel);
            item.SubItems.Add(vol.BusType.ToDisplayName());
            item.SubItems.Add(vol.EffectiveSerial);
            item.SubItems.Add(statusDisplay);
            item.SubItems.Add(vol.VolumeGuid ?? "(Unmounted / RAW)");

            if (vol.IsBitLockerLocked)
            {
                item.BackColor = Color.Lavender;
            }
            else if (vol.IsReadOnly)
            {
                item.BackColor = Color.LemonChiffon;
            }
            else if (string.Equals(vol.FileSystem, "RAW", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(vol.VolumeHealthStatus, "Unhealthy", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(vol.DiskHealthStatus, "Unhealthy", StringComparison.OrdinalIgnoreCase))
            {
                item.BackColor = Color.MistyRose;
            }

            _drivesListView.Items.Add(item);

            if (previousIdentity is not null &&
                string.Equals(vol.DiskUniqueId, previousIdentity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(vol.VolumeGuid, previousIdentity.VolumeGuid, StringComparison.OrdinalIgnoreCase))
            {
                itemToReselect = item;
            }
        }

        if (itemToReselect is not null)
        {
            itemToReselect.Selected = true;
        }
        else if (previousIdentity is null && _drivesListView.Items.Count > 0)
        {
            _drivesListView.Items[0].Selected = true;
        }

        _drivesListView.EndUpdate();
        UpdateSelectionDetails();
    }

    public void SetBusy(bool isBusy, string statusText)
    {
        _statusLabel.Text = statusText;
        _drivesListView.Enabled = !isBusy;
        _checkUpdatesButton.Enabled = !isBusy;
        _refreshButton.Enabled = !isBusy;
        _scanFixButton.Enabled = !isBusy;
        _scanOnlyButton.Enabled = !isBusy;
        _deepScanButton.Enabled = !isBusy;
        _imageButton.Enabled = !isBusy;
        _malwareScanButton.Enabled = !isBusy;
        _unhideButton.Enabled = !isBusy;
        _clearReadOnlyButton.Enabled = !isBusy;
        _safeEjectButton.Enabled = !isBusy;
        _formatButton.Enabled = !isBusy;
        _wipeButton.Enabled = !isBusy;
        _cancelButton.Enabled = isBusy;
        UseWaitCursor = isBusy;

        if (!isBusy && _closeWhenIdle)
        {
            _closeWhenIdle = false;
            BeginInvoke(Close);
        }
    }

    public void SetStatus(string statusText)
    {
        _statusLabel.Text = statusText;
    }

    public void SetProgress(double? percent)
    {
        if (percent is null)
        {
            _progressBar.Style = ProgressBarStyle.Marquee;
            _progressBar.MarqueeAnimationSpeed = 25;
        }
        else
        {
            _progressBar.Style = ProgressBarStyle.Continuous;
            _progressBar.Value = Math.Clamp((int)Math.Round(percent.Value), 0, 100);
        }
    }

    public void SetAuditLogPath(string path)
    {
        _auditPathLink.Text = $"Audit log: {path} (Click to view)";
    }

    public void AppendLog(string message)
    {
        if (IsDisposed)
        {
            return;
        }

        var line = $"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}";
        if (_logBox.TextLength + line.Length > MaxLogCharacters)
        {
            var keep = _logBox.Text[^Math.Min(_logBox.TextLength, LogTrimToCharacters)..];
            var firstNewLine = keep.IndexOf(Environment.NewLine, StringComparison.Ordinal);
            if (firstNewLine >= 0)
            {
                keep = keep[(firstNewLine + Environment.NewLine.Length)..];
            }

            _logBox.Text = "[Log truncated to keep UI responsive — full history is preserved in audit.jsonl]" +
                           Environment.NewLine + keep + line;
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
            return;
        }

        _logBox.AppendText(line);
    }

    public void ClearLog()
    {
        _logBox.Clear();
    }

    public string? PromptSaveImagePath(UsbVolumeInfo volume)
    {
        using var sfd = new SaveFileDialog
        {
            Title = $"Save Raw Disk Image for Disk {volume.DiskNumber} ({volume.EffectiveModel})",
            Filter = "Raw Disk Image (*.img)|*.img|Raw Binary (*.raw)|*.raw|All Files (*.*)|*.*",
            DefaultExt = "img",
            FileName = $"usb-disk{volume.DiskNumber}-{DateTime.Now:yyyyMMdd-HHmmss}.img",
            AddExtension = true,
            OverwritePrompt = false,
        };

        return sfd.ShowDialog(this) == DialogResult.OK ? sfd.FileName : null;
    }

    public bool ConfirmImageWholeDisk(UsbVolumeInfo volume)
    {
        var res = MessageBox.Show(
            this,
            $"Choose imaging scope for Disk {volume.DiskNumber} ({volume.EffectiveModel}):\n\n" +
            $"• Click Yes to image the ENTIRE physical disk (recommended — preserves partition table & all partitions).\n" +
            $"• Click No to image ONLY volume {volume.DriveSelector ?? volume.VolumeGuid}.",
            "Disk Image Scope",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1);

        return res == DialogResult.Yes;
    }

    public bool ConfirmResumeExistingImage(string imagePath)
    {
        var res = MessageBox.Show(
            this,
            $"An existing partial image and checkpoint log were found for:\n{imagePath}\n\n" +
            "Click Yes to resume from the last completed sector checkpoint, or No to overwrite and start from byte 0.",
            "Resume Interrupted Disk Image?",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1);

        return res == DialogResult.Yes;
    }

    public string? PromptExportReportPath()
    {
        using var sfd = new SaveFileDialog
        {
            Title = "Export Technician Diagnostic Report",
            Filter = "Text Report (*.txt)|*.txt|All Files (*.*)|*.*",
            DefaultExt = "txt",
            FileName = $"usbrepair-report-{DateTime.Now:yyyyMMdd-HHmmss}.txt",
            AddExtension = true,
            OverwritePrompt = true,
        };

        return sfd.ShowDialog(this) == DialogResult.OK ? sfd.FileName : null;
    }

    public void OpenAuditLogViewer(string auditLogPath)
    {
        using var viewer = new AuditLogViewerDialog(auditLogPath);
        viewer.ShowDialog(this);
    }

    public void OpenAntivirusScanner(
        RepairService repairService,
        IReadOnlyList<UsbVolumeInfo> volumes,
        UsbVolumeInfo? selectedVolume)
    {
        using var scannerForm = new UsbAntivirusForm(repairService, volumes, selectedVolume);
        scannerForm.ShowDialog(this);
    }

    public bool ConfirmDeepBadSectorRecovery(UsbVolumeInfo volume)
    {
        var result = MessageBox.Show(
            this,
            $"Deep bad-sector recovery (chkdsk /r /x) can run for hours and writes directly to the drive.\n\n" +
            $"If '{volume.EffectiveModel}' has hardware I/O errors, writing to it can accelerate flash failure. " +
            $"Use 'Create Disk Image...' first to preserve readable sectors before running /r.\n\n" +
            $"Proceed with chkdsk /r /x on {volume.DriveSelector ?? $"Disk {volume.DiskNumber}"}?",
            "Data-Safety Warning: Deep Bad-Sector Scan",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2);

        return result == DialogResult.Yes;
    }

    public bool ConfirmImageBeforeRepairOffer(UsbVolumeInfo volume)
    {
        var result = MessageBox.Show(
            this,
            $"Repair reported errors that could not be fixed cleanly on '{volume.EffectiveModel}'.\n\n" +
            $"Would you like to create a sector-by-sector rescue image (.img) now before attempting further repairs?",
            "Create Rescue Image First?",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1);

        return result == DialogResult.Yes;
    }

    public UnhideConfirmResult ConfirmUnhidePlan(UnhidePreparation preparation)
    {
        using var dialog = new UnhidePreviewDialog(preparation);
        var confirmed = dialog.ShowDialog(this) == DialogResult.OK;
        return new UnhideConfirmResult(confirmed, confirmed && dialog.DeleteFlaggedShortcuts);
    }

    public FormatDialogResult? PromptFormatConfirmation(UsbVolumeInfo volume)
    {
        using var dialog = new FormatConfirmDialog(volume, isDiskWipe: false);
        return dialog.ShowDialog(this) == DialogResult.OK ? dialog.FormatResult : null;
    }

    public WipeDialogResult? PromptWipeConfirmation(UsbVolumeInfo volume)
    {
        using var dialog = new FormatConfirmDialog(volume, isDiskWipe: true);
        return dialog.ShowDialog(this) == DialogResult.OK ? dialog.WipeResult : null;
    }

    public bool ConfirmInstallUpdate(Version currentVersion, AppUpdateInfo update, bool willUseMsi)
    {
        using var dialog = new UpdateAvailableDialog(currentVersion, update, willUseMsi);
        return dialog.ShowDialog(this) == DialogResult.OK;
    }

    public void RequestApplicationExit()
    {
        _allowSilentExitForUpdate = true;
        Close();
    }

    public void ShowInfo(string title, string message) =>
        MessageBox.Show(this, message, title, MessageBoxButtons.OK, MessageBoxIcon.Information);

    public void ShowWarning(string title, string message) =>
        MessageBox.Show(this, message, title, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    public void ShowError(string title, string message) =>
        MessageBox.Show(this, message, title, MessageBoxButtons.OK, MessageBoxIcon.Error);

    private void UpdateSelectionDetails()
    {
        var vol = SelectedVolume;
        _detailsLabel.Text = vol is null
            ? "No USB volume selected."
            : $"Selected: {vol.FormatSummary()} | Volume GUID: {vol.VolumeGuid ?? "(none)"}";
    }

    private Button CreateActionButton(string text, int minWidth, string description, Func<Task> onClick)
    {
        var btn = new Button
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(minWidth, 32),
            Padding = new Padding(8, 2, 8, 2),
            Margin = new Padding(0, 0, 6, 4),
        };
        btn.Click += async (_, _) => await onClick().ConfigureAwait(true);
        // Show full wrapped description in the dedicated contextual hint bar below the toolbar
        // without spawning a wide popup tooltip directly on top of the description bar.
        AttachDescription(btn, description, attachPopupTooltip: false);
        return btn;
    }

    private void AttachDescription(Control control, string description, bool attachPopupTooltip = true)
    {
        if (attachPopupTooltip)
        {
            _toolTip.SetToolTip(control, WrapTooltipText(description, maxLineLength: 62));
        }

        control.MouseEnter += (_, _) => _actionDescriptionLabel.Text = description;
        control.Enter += (_, _) =>
        {
            _focusedDescription = description;
            _actionDescriptionLabel.Text = description;
        };
        control.Leave += (_, _) => _focusedDescription = DefaultActionHint;
        control.MouseLeave += (_, _) => _actionDescriptionLabel.Text = _focusedDescription;
    }

    private static string WrapTooltipText(string text, int maxLineLength)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length <= maxLineLength)
        {
            return text;
        }

        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var lines = new List<string>();
        var current = new System.Text.StringBuilder();

        foreach (var word in words)
        {
            if (current.Length > 0 && current.Length + 1 + word.Length > maxLineLength)
            {
                lines.Add(current.ToString());
                current.Clear();
            }

            if (current.Length > 0)
            {
                current.Append(' ');
            }

            current.Append(word);
        }

        if (current.Length > 0)
        {
            lines.Add(current.ToString());
        }

        return string.Join(Environment.NewLine, lines);
    }

    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);

        if (m.Msg == WmDeviceChange)
        {
            var eventType = m.WParam.ToInt32();
            if (eventType is DbtDeviceArrival or DbtDeviceRemoveComplete && m.LParam != IntPtr.Zero)
            {
                var deviceType = System.Runtime.InteropServices.Marshal.ReadInt32(m.LParam, 4);
                if (deviceType is DbtDevTypVolume or DbtDevTypDeviceInterface)
                {
                    _deviceChangeDebounceTimer.Stop();
                    _deviceChangeDebounceTimer.Start();
                }
            }
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _deviceChangeDebounceTimer.Stop();
            _deviceChangeDebounceTimer.Dispose();
            _toolTip.Dispose();
            foreach (var font in _ownedFonts)
            {
                font.Dispose();
            }

            _ownedFonts.Clear();
        }

        base.Dispose(disposing);
    }

    private static string BuildHealthStatusDisplay(UsbVolumeInfo vol)
    {
        var parts = new List<string>();
        var baseHealth = vol.VolumeHealthStatus == "Unknown" ? vol.DiskHealthStatus : vol.VolumeHealthStatus;
        if (!string.IsNullOrWhiteSpace(baseHealth))
        {
            parts.Add(baseHealth);
        }

        if (vol.IsReadOnly)
        {
            parts.Add("Read-Only");
        }

        if (vol.IsBitLockerLocked)
        {
            parts.Add("BitLocker Locked");
        }

        return string.Join(" | ", parts);
    }

    private async Task InvokePresenterAsync(Func<MainPresenter, Task> call)
    {
        if (_presenter is null)
        {
            return;
        }

        await call(_presenter).ConfigureAwait(true);
    }

    private void OnMainFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (_allowSilentExitForUpdate)
        {
            return;
        }

        if (_presenter?.IsBusy == true)
        {
            if (_closeWhenIdle)
            {
                e.Cancel = true;
                return;
            }

            var confirm = MessageBox.Show(
                this,
                "An operation is currently running. Cancel it cleanly and exit once it stops?",
                "Operation In Progress",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);

            if (confirm != DialogResult.Yes)
            {
                e.Cancel = true;
                return;
            }

            _closeWhenIdle = true;
            e.Cancel = true;
            _presenter.OnCancelClicked();
            return;
        }
    }

    private Font TrackFont(Font font)
    {
        _ownedFonts.Add(font);
        return font;
    }

    private void TryApplyEmbeddedAppIcon()
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(Environment.ProcessPath) && File.Exists(Environment.ProcessPath))
            {
                Icon = Icon.ExtractAssociatedIcon(Environment.ProcessPath);
            }
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or System.ComponentModel.Win32Exception)
        {
        }
    }

    private static string GetAppDisplayVersion()
    {
        var infoVersion = typeof(MainForm).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;

        if (!string.IsNullOrWhiteSpace(infoVersion))
        {
            var plusIdx = infoVersion.IndexOf('+', StringComparison.Ordinal);
            return plusIdx > 0 ? infoVersion[..plusIdx] : infoVersion;
        }

        var version = typeof(MainForm).Assembly.GetName().Version;
        return version is not null ? $"{version.Major}.{version.Minor}.{version.Build}" : "1.0.0";
    }

    private static bool IsRunningAsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}
