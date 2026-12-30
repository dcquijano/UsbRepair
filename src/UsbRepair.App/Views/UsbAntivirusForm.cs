using System.Globalization;
using System.Text;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;

namespace UsbRepair.App.Views;

/// <summary>
/// Dedicated WinForms window for the built-in USB Antivirus scanner.
/// Scans selected USB drives directly inside the app (with optional Windows Defender cross-check)
/// and supports safe quarantine, confirmed deletion, and report export.
/// </summary>
public sealed class UsbAntivirusForm : Form
{
    private readonly RepairService _repairService;
    private readonly List<Font> _ownedFonts = [];
    private readonly bool _defenderAvailable;

    private readonly ComboBox _driveComboBox;
    private readonly Button _refreshDrivesButton;
    private readonly ComboBox _scanModeComboBox;
    private readonly CheckBox _includeDefenderCheckBox;
    private readonly Button _startScanButton;
    private readonly Button _stopScanButton;

    private readonly Panel _verdictPanel;
    private readonly Label _verdictTitleLabel;
    private readonly Label _verdictSubtitleLabel;
    private readonly ProgressBar _progressBar;
    private readonly Label _statsLabel;

    private readonly ListView _findingsListView;
    private readonly TextBox _detailsBox;
    private readonly TextBox _logBox;

    private readonly Button _selectAllButton;
    private readonly Button _selectNoneButton;
    private readonly Button _quarantineButton;
    private readonly Button _deleteButton;
    private readonly Button _exportReportButton;
    private readonly Button _closeButton;

    private IReadOnlyList<UsbVolumeInfo> _availableVolumes;
    private AntivirusScanReport? _lastReport;
    private CancellationTokenSource? _activeCts;
    private bool _isBusy;
    private bool _closeWhenIdle;

    public UsbAntivirusForm(
        RepairService repairService,
        IReadOnlyList<UsbVolumeInfo> volumes,
        UsbVolumeInfo? initialSelection)
    {
        ArgumentNullException.ThrowIfNull(repairService);
        ArgumentNullException.ThrowIfNull(volumes);

        _repairService = repairService;
        _availableVolumes = volumes;
        _defenderAvailable = !string.IsNullOrWhiteSpace(DefenderMalwareScanner.ResolveDefaultMpCmdRunPath());

        Text = "USB Antivirus — Built-In Threat Scanner";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.Sizable;
        MinimizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(980, 700);
        MinimumSize = new Size(820, 580);
        Font = TrackFont(new Font("Segoe UI", 9.5f));

        var mainLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ColumnCount = 1,
            RowCount = 6,
        };
        mainLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Header
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Drive & scan controls
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Verdict banner
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Progress & stats
        mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // Findings + Details/Log
        mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Footer actions

        // Row 0: Header
        var headerPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var titleLabel = new Label
        {
            Text = "USB Antivirus Scanner (Built-In Engine)",
            Font = TrackFont(new Font("Segoe UI", 12.5f, FontStyle.Bold)),
            ForeColor = Color.FromArgb(15, 23, 42),
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 2),
        };

        var subtitleLabel = new Label
        {
            Text = "Detects autorun.inf worms, shortcut-virus .lnk clones, hidden executables, double-extension disguises, fake document PE binaries, suspicious scripts, EICAR & SHA-256 signatures — no Windows Defender required.",
            AutoSize = false,
            Dock = DockStyle.Fill,
            Height = 34,
            ForeColor = SystemColors.ControlDarkDark,
        };

        headerPanel.Controls.Add(titleLabel, 0, 0);
        headerPanel.Controls.Add(subtitleLabel, 0, 1);
        mainLayout.Controls.Add(headerPanel, 0, 0);

        // Row 1: Drive selector & scan controls
        var controlsGroup = new GroupBox
        {
            Text = "Scan Target && Options",
            Dock = DockStyle.Fill,
            AutoSize = true,
            Padding = new Padding(10, 8, 10, 8),
            Margin = new Padding(0, 0, 0, 8),
        };

        var controlsGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 5,
            RowCount = 2,
            AutoSize = true,
        };
        controlsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        controlsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        controlsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        controlsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        controlsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var driveLabel = new Label
        {
            Text = "USB Drive:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 0, 8, 6),
        };

        _driveComboBox = new ComboBox
        {
            Dock = DockStyle.Fill,
            DropDownStyle = ComboBoxStyle.DropDownList,
            Margin = new Padding(0, 0, 8, 6),
        };
        _driveComboBox.SelectedIndexChanged += (_, _) => UpdateActionButtonStates();

        _refreshDrivesButton = new Button
        {
            Text = "Refresh",
            AutoSize = true,
            MinimumSize = new Size(80, 28),
            Margin = new Padding(0, 0, 8, 6),
        };
        _refreshDrivesButton.Click += async (_, _) => await RefreshDrivesAsync().ConfigureAwait(true);

        _startScanButton = new Button
        {
            Text = "Start Scan",
            AutoSize = true,
            MinimumSize = new Size(105, 30),
            BackColor = Color.FromArgb(29, 78, 216),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            Margin = new Padding(0, 0, 6, 6),
        };
        _startScanButton.FlatAppearance.BorderSize = 0;
        _startScanButton.Click += async (_, _) => await StartScanAsync().ConfigureAwait(true);

        _stopScanButton = new Button
        {
            Text = "Stop Scan",
            AutoSize = true,
            MinimumSize = new Size(92, 30),
            BackColor = Color.Firebrick,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Enabled = false,
            Margin = new Padding(0, 0, 0, 6),
        };
        _stopScanButton.FlatAppearance.BorderSize = 0;
        _stopScanButton.Click += (_, _) => CancelActiveOperation();

        controlsGrid.Controls.Add(driveLabel, 0, 0);
        controlsGrid.Controls.Add(_driveComboBox, 1, 0);
        controlsGrid.Controls.Add(_refreshDrivesButton, 2, 0);
        controlsGrid.Controls.Add(_startScanButton, 3, 0);
        controlsGrid.Controls.Add(_stopScanButton, 4, 0);

        var modeLabel = new Label
        {
            Text = "Scan Mode:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 2, 8, 0),
        };

        var optionsFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            Margin = new Padding(0),
        };

        _scanModeComboBox = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 235,
            Margin = new Padding(0, 0, 16, 0),
        };
        _scanModeComboBox.Items.Add("Quick Scan (Root + Hidden + Scripts)");
        _scanModeComboBox.Items.Add("Full Deep Scan (Recursive + All Checks)");
        _scanModeComboBox.SelectedIndex = 0;

        _includeDefenderCheckBox = new CheckBox
        {
            AutoSize = true,
            Checked = _defenderAvailable,
            Enabled = _defenderAvailable,
            Text = _defenderAvailable
                ? "Also cross-check with Windows Defender (MpCmdRun.exe)"
                : "Windows Defender CLI not found (built-in engine only)",
            Margin = new Padding(0, 4, 0, 0),
        };

        optionsFlow.Controls.Add(_scanModeComboBox);
        optionsFlow.Controls.Add(_includeDefenderCheckBox);

        controlsGrid.Controls.Add(modeLabel, 0, 1);
        controlsGrid.Controls.Add(optionsFlow, 1, 1);
        controlsGrid.SetColumnSpan(optionsFlow, 4);

        controlsGroup.Controls.Add(controlsGrid);
        mainLayout.Controls.Add(controlsGroup, 0, 1);

        // Row 2: Color-coded verdict banner
        _verdictPanel = new Panel
        {
            Dock = DockStyle.Fill,
            Height = 58,
            Padding = new Padding(12, 8, 12, 8),
            Margin = new Padding(0, 0, 0, 6),
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = Color.FromArgb(241, 245, 249),
        };

        _verdictTitleLabel = new Label
        {
            Text = "READY TO SCAN — No virus check performed yet",
            Font = TrackFont(new Font("Segoe UI", 10.5f, FontStyle.Bold)),
            ForeColor = Color.FromArgb(30, 41, 59),
            Dock = DockStyle.Top,
            Height = 22,
        };

        _verdictSubtitleLabel = new Label
        {
            Text = "Select a USB drive and click 'Start Scan' to inspect it for malware and suspicious artifacts.",
            ForeColor = Color.FromArgb(51, 65, 85),
            Dock = DockStyle.Fill,
            AutoEllipsis = true,
        };

        _verdictPanel.Controls.Add(_verdictSubtitleLabel);
        _verdictPanel.Controls.Add(_verdictTitleLabel);
        mainLayout.Controls.Add(_verdictPanel, 0, 2);

        // Row 3: Progress bar + live stats
        var progressRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        progressRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 260));
        progressRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        _progressBar = new ProgressBar
        {
            Dock = DockStyle.Fill,
            Height = 22,
            Minimum = 0,
            Maximum = 100,
            Style = ProgressBarStyle.Continuous,
        };

        _statsLabel = new Label
        {
            Dock = DockStyle.Fill,
            AutoEllipsis = true,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(10, 0, 0, 0),
            Text = "Files: 0  |  Threats: 0  |  Skipped: 0  |  Data: 0 B",
        };

        progressRow.Controls.Add(_progressBar, 0, 0);
        progressRow.Controls.Add(_statsLabel, 1, 0);
        mainLayout.Controls.Add(progressRow, 0, 3);

        // Row 4: Findings list + Details/Log tabs
        var splitContainer = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal,
            FixedPanel = FixedPanel.Panel2,
            SplitterDistance = 285,
            Panel1MinSize = 140,
            Panel2MinSize = 135,
        };

        _findingsListView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            CheckBoxes = true,
            FullRowSelect = true,
            GridLines = true,
        };
        _findingsListView.Columns.Add("Severity", 90);
        _findingsListView.Columns.Add("Category", 125);
        _findingsListView.Columns.Add("File / Relative Path", 270);
        _findingsListView.Columns.Add("Threat Name", 205);
        _findingsListView.Columns.Add("Size", 80);
        _findingsListView.Columns.Add("SHA-256", 130);
        _findingsListView.SelectedIndexChanged += (_, _) => UpdateSelectedThreatDetails();
        _findingsListView.ItemChecked += (_, _) => UpdateActionButtonStates();
        splitContainer.Panel1.Controls.Add(_findingsListView);

        var bottomTabs = new TabControl
        {
            Dock = DockStyle.Fill,
        };

        var detailsTab = new TabPage("Selected Threat Details");
        _detailsBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Font = TrackFont(new Font("Segoe UI", 9f)),
            BackColor = SystemColors.Window,
            Text = "Select a flagged item above to inspect its full path, detection reason, SHA-256 hash, and recommended action.",
        };
        detailsTab.Controls.Add(_detailsBox);

        var logTab = new TabPage("Scan Log");
        _logBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = TrackFont(new Font("Consolas", 8.75f)),
            BackColor = Color.FromArgb(24, 24, 27),
            ForeColor = Color.FromArgb(228, 228, 231),
        };
        logTab.Controls.Add(_logBox);

        bottomTabs.TabPages.Add(detailsTab);
        bottomTabs.TabPages.Add(logTab);
        splitContainer.Panel2.Controls.Add(bottomTabs);
        mainLayout.Controls.Add(splitContainer, 0, 4);

        // Row 5: Footer actions
        var footer = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            AutoSize = true,
            Margin = new Padding(0, 8, 0, 0),
        };
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var leftButtons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            Margin = new Padding(0),
        };

        _selectAllButton = new Button
        {
            Text = "Select All",
            AutoSize = true,
            MinimumSize = new Size(80, 30),
            Margin = new Padding(0, 0, 6, 0),
        };
        _selectAllButton.Click += (_, _) => SetAllChecked(true);

        _selectNoneButton = new Button
        {
            Text = "Select None",
            AutoSize = true,
            MinimumSize = new Size(88, 30),
            Margin = new Padding(0, 0, 12, 0),
        };
        _selectNoneButton.Click += (_, _) => SetAllChecked(false);

        _quarantineButton = new Button
        {
            Text = "Quarantine Selected",
            AutoSize = true,
            MinimumSize = new Size(140, 30),
            Margin = new Padding(0, 0, 6, 0),
        };
        _quarantineButton.Click += async (_, _) => await QuarantineSelectedAsync().ConfigureAwait(true);

        _deleteButton = new Button
        {
            Text = "Delete Selected...",
            AutoSize = true,
            MinimumSize = new Size(130, 30),
            ForeColor = Color.DarkRed,
            Margin = new Padding(0, 0, 6, 0),
        };
        _deleteButton.Click += async (_, _) => await DeleteSelectedAsync().ConfigureAwait(true);

        leftButtons.Controls.AddRange([_selectAllButton, _selectNoneButton, _quarantineButton, _deleteButton]);

        var rightButtons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            Margin = new Padding(0),
        };

        _closeButton = new Button
        {
            Text = "Close",
            AutoSize = true,
            MinimumSize = new Size(86, 30),
            Margin = new Padding(6, 0, 0, 0),
        };
        _closeButton.Click += (_, _) => Close();

        _exportReportButton = new Button
        {
            Text = "Export Report...",
            AutoSize = true,
            MinimumSize = new Size(118, 30),
            Enabled = false,
            Margin = new Padding(0),
        };
        _exportReportButton.Click += (_, _) => ExportReport();

        rightButtons.Controls.Add(_closeButton);
        rightButtons.Controls.Add(_exportReportButton);

        footer.Controls.Add(leftButtons, 0, 0);
        footer.Controls.Add(rightButtons, 1, 0);
        mainLayout.Controls.Add(footer, 0, 5);

        Controls.Add(mainLayout);
        AcceptButton = null;
        CancelButton = null;

        PopulateDriveList(_availableVolumes, initialSelection);
        AppendLog($"Built-in USB Antivirus ready. Quarantine folder: {_repairService.QuarantineRootDirectory}");
        if (_defenderAvailable)
        {
            AppendLog("Windows Defender CLI (MpCmdRun.exe) detected and available for optional cross-checking.");
        }
        else
        {
            AppendLog("Windows Defender CLI not found — built-in scanner will operate standalone.");
        }

        FormClosing += OnFormClosing;
    }

    private UsbVolumeInfo? SelectedVolume =>
        _driveComboBox.SelectedItem is DriveComboItem item ? item.Volume : null;

    private async Task RefreshDrivesAsync()
    {
        if (_isBusy)
        {
            return;
        }

        var previous = SelectedVolume;
        SetBusy(true, "Refreshing USB drives...", indeterminate: true);

        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        try
        {
            var refreshed = await _repairService.ListSafeUsbVolumesAsync(cts.Token).ConfigureAwait(true);
            _availableVolumes = refreshed;
            PopulateDriveList(refreshed, previous);
            AppendLog($"Refreshed USB drive list: found {refreshed.Count} safe USB volume(s).");
        }
        catch (OperationCanceledException)
        {
            AppendLog("Drive refresh cancelled.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppendLog($"Failed to refresh USB drives: {ex.Message}");
            MessageBox.Show(this, ex.Message, "Refresh Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _activeCts = null;
            SetBusy(false);
        }
    }

    private async Task StartScanAsync()
    {
        var volume = SelectedVolume;
        if (volume is null)
        {
            MessageBox.Show(
                this,
                "Insert a USB drive and click Refresh first.",
                "No USB Drive Selected",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        if (_isBusy)
        {
            return;
        }

        var mode = _scanModeComboBox.SelectedIndex == 1
            ? AntivirusScanMode.FullDeep
            : AntivirusScanMode.Quick;
        var includeDefender = _defenderAvailable && _includeDefenderCheckBox.Checked;

        _findingsListView.Items.Clear();
        _lastReport = null;
        _detailsBox.Text = "Scan running...";
        _statsLabel.Text = "Files: 0  |  Threats: 0  |  Skipped: 0  |  Data: 0 B";

        SetVerdictBanner(
            Color.FromArgb(219, 234, 254),
            Color.FromArgb(30, 58, 138),
            $"SCANNING {volume.DriveSelector ?? $"Disk {volume.DiskNumber}"} ({mode})...",
            includeDefender
                ? "Running built-in USB threat scan followed by Windows Defender cross-check."
                : "Running built-in USB threat scan (standalone mode).");

        SetBusy(true, null, indeterminate: false);
        _progressBar.Style = ProgressBarStyle.Continuous;
        _progressBar.Value = 0;

        using var cts = new CancellationTokenSource();
        _activeCts = cts;

        var logProgress = new Progress<string>(AppendLog);
        var scanProgress = new Progress<AntivirusScanProgress>(p =>
        {
            if (IsDisposed)
            {
                return;
            }

            _progressBar.Value = Math.Clamp((int)Math.Round(p.PercentEstimate), 0, 100);
            _statsLabel.Text =
                $"Files: {p.FilesScanned}  |  Threats: {p.ThreatsFound}  |  Data: {UsbVolumeInfo.FormatBytes((ulong)Math.Max(0, p.BytesScanned))}";
            if (!string.IsNullOrEmpty(p.CurrentPath))
            {
                _verdictSubtitleLabel.Text = $"Scanning: {p.CurrentPath}";
            }
        });

        try
        {
            var result = await _repairService
                .RunAntivirusScanAsync(volume.ToIdentity(), mode, includeDefender, scanProgress, logProgress, cts.Token)
                .ConfigureAwait(true);

            if (result.Cancelled)
            {
                SetVerdictBanner(
                    Color.FromArgb(241, 245, 249),
                    Color.FromArgb(71, 85, 105),
                    "SCAN CANCELLED",
                    "The scan was stopped before completing.");
                _detailsBox.Text = "Scan cancelled by user.";
                return;
            }

            if (!result.Succeeded || result.Value is null)
            {
                SetVerdictBanner(
                    Color.FromArgb(254, 243, 199),
                    Color.FromArgb(146, 64, 14),
                    "SCAN COULD NOT COMPLETE",
                    result.Message);
                _detailsBox.Text = result.Message;
                return;
            }

            var report = result.Value;
            _lastReport = report;
            PopulateFindings(report.Findings);
            _progressBar.Value = 100;

            var defenderText = report.DefenderResult is { } def
                ? $"  |  Defender: {def.Status}"
                : string.Empty;

            _statsLabel.Text =
                $"Files: {report.FilesScanned}  |  Threats: {report.Findings.Count}  |  Skipped: {report.SkippedCount}  |  Data: {UsbVolumeInfo.FormatBytes((ulong)Math.Max(0, report.BytesScanned))}  |  Time: {report.Duration.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture)}s{defenderText}";

            ApplyReportVerdictBanner(report);
            _detailsBox.Text = report.Findings.Count > 0
                ? "Select any flagged item above to inspect its full path, reason, SHA-256 hash, and recommendation."
                : "No suspicious files, scripts, shortcut-virus clones, or known threat signatures were detected.";
        }
        catch (OperationCanceledException)
        {
            SetVerdictBanner(
                Color.FromArgb(241, 245, 249),
                Color.FromArgb(71, 85, 105),
                "SCAN CANCELLED",
                "The scan was stopped before completing.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppendLog($"Unexpected scan error: {ex.Message}");
            SetVerdictBanner(
                Color.FromArgb(254, 226, 226),
                Color.FromArgb(127, 29, 29),
                "SCAN ERROR",
                ex.Message);
        }
        finally
        {
            _activeCts = null;
            SetBusy(false);
        }
    }

    private async Task QuarantineSelectedAsync()
    {
        var volume = SelectedVolume;
        var selected = GetCheckedFindings();
        if (volume is null || selected.Count == 0 || _isBusy)
        {
            return;
        }

        var confirm = MessageBox.Show(
            this,
            $"Move {selected.Count} flagged item(s) into isolated quarantine?\n\n" +
            $"Quarantine folder:\n{_repairService.QuarantineRootDirectory}\n\n" +
            "Files are renamed with a .quarantined extension so they cannot run accidentally and logged to manifest.json + audit.jsonl.",
            "Confirm Quarantine",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1);

        if (confirm != DialogResult.Yes)
        {
            return;
        }

        SetBusy(true, null, indeterminate: true);
        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        var logProgress = new Progress<string>(AppendLog);

        try
        {
            var result = await _repairService
                .QuarantineThreatsAsync(volume.ToIdentity(), selected, logProgress, cts.Token)
                .ConfigureAwait(true);

            if (result.Cancelled)
            {
                return;
            }

            if (result.Value is { SucceededCount: > 0 })
            {
                RemoveResolvedItems(selected);
                UpdatePostRemediationBanner();
                var qPath = result.Value.QuarantineDirectory ?? _repairService.QuarantineRootDirectory;
                MessageBox.Show(
                    this,
                    $"{result.Message}\n\nQuarantine location:\n{qPath}",
                    "Quarantine Complete",
                    MessageBoxButtons.OK,
                    result.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            }
            else
            {
                MessageBox.Show(this, result.Message, "Quarantine", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppendLog($"Quarantine error: {ex.Message}");
            MessageBox.Show(this, ex.Message, "Quarantine Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _activeCts = null;
            SetBusy(false);
        }
    }

    private async Task DeleteSelectedAsync()
    {
        var volume = SelectedVolume;
        var selected = GetCheckedFindings();
        if (volume is null || selected.Count == 0 || _isBusy)
        {
            return;
        }

        var previewNames = string.Join("\n", selected.Take(6).Select(f => $"  • {f.RelativePath}"));
        if (selected.Count > 6)
        {
            previewNames += $"\n  ... and {selected.Count - 6} more file(s)";
        }

        var confirm = MessageBox.Show(
            this,
            $"PERMANENTLY DELETE {selected.Count} selected file(s) from {volume.DriveSelector ?? $"Disk {volume.DiskNumber}"}?\n\n" +
            $"{previewNames}\n\n" +
            "This cannot be undone. Consider 'Quarantine Selected' if you are unsure about any file.",
            "Confirm Permanent Deletion",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2);

        if (confirm != DialogResult.Yes)
        {
            return;
        }

        SetBusy(true, null, indeterminate: true);
        using var cts = new CancellationTokenSource();
        _activeCts = cts;
        var logProgress = new Progress<string>(AppendLog);

        try
        {
            var result = await _repairService
                .DeleteThreatsAsync(volume.ToIdentity(), selected, logProgress, cts.Token)
                .ConfigureAwait(true);

            if (result.Cancelled)
            {
                return;
            }

            if (result.Value is { SucceededCount: > 0 })
            {
                RemoveResolvedItems(selected);
                UpdatePostRemediationBanner();
                MessageBox.Show(
                    this,
                    result.Message,
                    "Deletion Complete",
                    MessageBoxButtons.OK,
                    result.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            }
            else
            {
                MessageBox.Show(this, result.Message, "Delete Threats", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppendLog($"Delete error: {ex.Message}");
            MessageBox.Show(this, ex.Message, "Delete Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _activeCts = null;
            SetBusy(false);
        }
    }

    private void ExportReport()
    {
        if (_lastReport is null)
        {
            return;
        }

        using var sfd = new SaveFileDialog
        {
            Title = "Export USB Antivirus Scan Report",
            Filter = "Text Report (*.txt)|*.txt|All Files (*.*)|*.*",
            DefaultExt = "txt",
            FileName = $"usb-antivirus-report-{DateTime.Now:yyyyMMdd-HHmmss}.txt",
            AddExtension = true,
            OverwritePrompt = true,
        };

        if (sfd.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            var r = _lastReport;
            var ci = CultureInfo.InvariantCulture;
            var sb = new StringBuilder();
            sb.AppendLine("USB Repair Tool — Built-In USB Antivirus Scan Report");
            sb.AppendLine(ci, $"Generated: {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
            sb.AppendLine(ci, $"Target: {r.VolumeRoot} (Disk {r.Target.DiskNumber}, Serial: {r.Target.SerialNumber})");
            sb.AppendLine(ci, $"Scan Mode: {r.Mode}");
            sb.AppendLine(ci, $"Verdict: {r.Verdict}");
            sb.AppendLine(ci, $"Files Scanned: {r.FilesScanned} | Directories: {r.DirectoriesScanned} | Skipped: {r.SkippedCount} | Bytes: {r.BytesScanned}");
            sb.AppendLine(ci, $"Duration: {r.Duration.TotalSeconds:0.00}s");
            sb.AppendLine(ci, $"Windows Defender Cross-Check: {(r.DefenderResult is null ? "Not run" : $"{r.DefenderResult.Status} — {r.DefenderResult.Summary}")}");
            sb.AppendLine(new string('=', 76));
            sb.AppendLine(ci, $"Findings ({r.Findings.Count}):");

            if (r.Findings.Count == 0)
            {
                sb.AppendLine("  (None — no threats detected)");
            }
            else
            {
                foreach (var f in r.Findings)
                {
                    sb.AppendLine(ci, $"  [{f.Severity}] {f.ThreatName} ({f.Category})");
                    sb.AppendLine(ci, $"    Path: {f.FullPath}");
                    sb.AppendLine(ci, $"    Size: {f.FileSizeBytes} bytes | Hidden/System: {f.IsHiddenOrSystem}");
                    sb.AppendLine(ci, $"    SHA-256: {f.Sha256Hex ?? "(not hashed)"}");
                    sb.AppendLine(ci, $"    Reason: {f.Reason}");
                    sb.AppendLine(ci, $"    Recommendation: {f.Recommendation}");
                    sb.AppendLine();
                }
            }

            sb.AppendLine(new string('=', 76));
            sb.AppendLine("Scan Log:");
            sb.AppendLine(_logBox.Text);

            File.WriteAllText(sfd.FileName, sb.ToString(), Encoding.UTF8);
            AppendLog($"Exported antivirus report to '{sfd.FileName}'.");
            MessageBox.Show(this, $"Report saved to:\n{sfd.FileName}", "Report Exported", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, $"Could not save report: {ex.Message}", "Export Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void PopulateDriveList(IReadOnlyList<UsbVolumeInfo> volumes, UsbVolumeInfo? preferred)
    {
        _driveComboBox.BeginUpdate();
        _driveComboBox.Items.Clear();

        var selectedIdx = -1;
        for (var i = 0; i < volumes.Count; i++)
        {
            var vol = volumes[i];
            _driveComboBox.Items.Add(new DriveComboItem(vol));
            if (preferred is not null &&
                string.Equals(vol.DiskUniqueId, preferred.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(vol.VolumeGuid, preferred.VolumeGuid, StringComparison.OrdinalIgnoreCase))
            {
                selectedIdx = i;
            }
        }

        if (selectedIdx >= 0)
        {
            _driveComboBox.SelectedIndex = selectedIdx;
        }
        else if (_driveComboBox.Items.Count > 0)
        {
            _driveComboBox.SelectedIndex = 0;
        }

        _driveComboBox.EndUpdate();
        UpdateActionButtonStates();
    }

    private void PopulateFindings(IReadOnlyList<AntivirusThreatFinding> findings)
    {
        _findingsListView.BeginUpdate();
        _findingsListView.Items.Clear();

        foreach (var f in findings)
        {
            var lvi = new ListViewItem(f.Severity.ToString())
            {
                Tag = f,
                // Pre-check Critical and High items for quick, safe quarantine.
                Checked = f.Severity is ThreatSeverity.Critical or ThreatSeverity.High,
                BackColor = f.Severity switch
                {
                    ThreatSeverity.Critical => Color.MistyRose,
                    ThreatSeverity.High => Color.PeachPuff,
                    ThreatSeverity.Medium => Color.LemonChiffon,
                    _ => Color.AliceBlue,
                },
            };
            lvi.SubItems.Add(f.Category.ToString());
            lvi.SubItems.Add(f.RelativePath);
            lvi.SubItems.Add(f.ThreatName);
            lvi.SubItems.Add(UsbVolumeInfo.FormatBytes((ulong)Math.Max(0, f.FileSizeBytes)));
            lvi.SubItems.Add(f.Sha256Hex is { Length: >= 12 } h ? $"{h[..12]}…" : f.Sha256Hex ?? "—");
            _findingsListView.Items.Add(lvi);
        }

        _findingsListView.EndUpdate();
        UpdateActionButtonStates();
    }

    private void ApplyReportVerdictBanner(AntivirusScanReport report)
    {
        switch (report.Verdict)
        {
            case AntivirusVerdict.Clean:
                SetVerdictBanner(
                    Color.FromArgb(220, 252, 231),
                    Color.FromArgb(20, 83, 45),
                    "USB APPEARS CLEAN — No viruses or threats found",
                    report.Summary);
                break;
            case AntivirusVerdict.Suspicious:
                SetVerdictBanner(
                    Color.FromArgb(254, 249, 195),
                    Color.FromArgb(113, 63, 18),
                    $"SUSPICIOUS — {report.Findings.Count} item(s) need review",
                    report.Summary);
                break;
            default:
                SetVerdictBanner(
                    Color.FromArgb(254, 226, 226),
                    Color.FromArgb(127, 29, 29),
                    $"THREATS DETECTED — {report.Findings.Count} flagged item(s) found!",
                    "Do NOT open flagged files. Click 'Quarantine Selected' to isolate them safely.");
                break;
        }
    }

    private void UpdatePostRemediationBanner()
    {
        var remaining = _findingsListView.Items.Count;
        if (remaining == 0)
        {
            SetVerdictBanner(
                Color.FromArgb(220, 252, 231),
                Color.FromArgb(20, 83, 45),
                "ALL FLAGGED ITEMS RESOLVED",
                "No remaining flagged threats in the scan list. You can run a Quick Scan again to verify.");
        }
        else
        {
            SetVerdictBanner(
                Color.FromArgb(254, 249, 195),
                Color.FromArgb(113, 63, 18),
                $"{remaining} FLAGGED ITEM(S) REMAINING",
                "Review the remaining items below or quarantine/delete them if untrusted.");
        }
    }

    private void RemoveResolvedItems(IReadOnlyList<AntivirusThreatFinding> resolved)
    {
        var resolvedPaths = new HashSet<string>(
            resolved.Select(f => f.FullPath),
            StringComparer.OrdinalIgnoreCase);

        _findingsListView.BeginUpdate();
        for (var i = _findingsListView.Items.Count - 1; i >= 0; i--)
        {
            if (_findingsListView.Items[i].Tag is AntivirusThreatFinding f &&
                resolvedPaths.Contains(f.FullPath))
            {
                _findingsListView.Items.RemoveAt(i);
            }
        }

        _findingsListView.EndUpdate();
        UpdateSelectedThreatDetails();
        UpdateActionButtonStates();
    }

    private void UpdateSelectedThreatDetails()
    {
        if (_findingsListView.SelectedItems.Count == 0 ||
            _findingsListView.SelectedItems[0].Tag is not AntivirusThreatFinding f)
        {
            return;
        }

        var sb = new StringBuilder();
        var ci = CultureInfo.InvariantCulture;
        sb.AppendLine(ci, $"Threat: {f.ThreatName}   |   Severity: {f.Severity}   |   Category: {f.Category}");
        sb.AppendLine(ci, $"File: {f.FullPath}");
        sb.AppendLine(ci, $"Size: {UsbVolumeInfo.FormatBytes((ulong)Math.Max(0, f.FileSizeBytes))} ({f.FileSizeBytes:N0} bytes)   |   Hidden/System: {(f.IsHiddenOrSystem ? "Yes" : "No")}");
        sb.AppendLine(ci, $"SHA-256: {f.Sha256Hex ?? "(not computed)"}");
        sb.AppendLine(ci, $"Reason: {f.Reason}");
        sb.AppendLine(ci, $"Recommendation: {f.Recommendation}");
        _detailsBox.Text = sb.ToString();
    }

    private List<AntivirusThreatFinding> GetCheckedFindings() =>
        _findingsListView.CheckedItems
            .Cast<ListViewItem>()
            .Select(i => i.Tag as AntivirusThreatFinding)
            .Where(f => f is not null)
            .Cast<AntivirusThreatFinding>()
            .ToList();

    private void SetAllChecked(bool isChecked)
    {
        _findingsListView.BeginUpdate();
        foreach (ListViewItem item in _findingsListView.Items)
        {
            item.Checked = isChecked;
        }

        _findingsListView.EndUpdate();
        UpdateActionButtonStates();
    }

    private void SetVerdictBanner(Color backColor, Color foreColor, string title, string subtitle)
    {
        _verdictPanel.BackColor = backColor;
        _verdictTitleLabel.ForeColor = foreColor;
        _verdictTitleLabel.Text = title;
        _verdictSubtitleLabel.ForeColor = foreColor;
        _verdictSubtitleLabel.Text = subtitle;
    }

    private void SetBusy(bool isBusy, string? subtitleOverride = null, bool indeterminate = true)
    {
        _isBusy = isBusy;
        _driveComboBox.Enabled = !isBusy;
        _refreshDrivesButton.Enabled = !isBusy;
        _scanModeComboBox.Enabled = !isBusy;
        _includeDefenderCheckBox.Enabled = !isBusy && _defenderAvailable;
        _startScanButton.Enabled = !isBusy && SelectedVolume is not null;
        _stopScanButton.Enabled = isBusy;
        _findingsListView.Enabled = !isBusy;
        UseWaitCursor = isBusy;

        if (subtitleOverride is not null)
        {
            _verdictSubtitleLabel.Text = subtitleOverride;
        }

        if (isBusy && indeterminate)
        {
            _progressBar.Style = ProgressBarStyle.Marquee;
            _progressBar.MarqueeAnimationSpeed = 25;
        }
        else if (!isBusy)
        {
            _progressBar.Style = ProgressBarStyle.Continuous;
        }

        UpdateActionButtonStates();

        if (!isBusy && _closeWhenIdle)
        {
            _closeWhenIdle = false;
            BeginInvoke(Close);
        }
    }

    private void UpdateActionButtonStates()
    {
        var hasItems = _findingsListView.Items.Count > 0;
        var hasChecked = _findingsListView.CheckedItems.Count > 0;
        var hasDrive = SelectedVolume is not null;

        _startScanButton.Enabled = !_isBusy && hasDrive;
        _selectAllButton.Enabled = !_isBusy && hasItems;
        _selectNoneButton.Enabled = !_isBusy && hasItems;
        _quarantineButton.Enabled = !_isBusy && hasDrive && hasChecked;
        _deleteButton.Enabled = !_isBusy && hasDrive && hasChecked;
        _exportReportButton.Enabled = !_isBusy && _lastReport is not null;
    }

    private void AppendLog(string message)
    {
        if (IsDisposed)
        {
            return;
        }

        _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
    }

    private void CancelActiveOperation()
    {
        var cts = _activeCts;
        if (cts is null || cts.IsCancellationRequested)
        {
            return;
        }

        AppendLog("Cancellation requested — stopping active operation...");
        cts.Cancel();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (!_isBusy)
        {
            return;
        }

        if (_closeWhenIdle)
        {
            e.Cancel = true;
            return;
        }

        var confirm = MessageBox.Show(
            this,
            "An antivirus operation is currently running. Stop it and close this window?",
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
        CancelActiveOperation();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _activeCts?.Cancel();
            _activeCts?.Dispose();
            _activeCts = null;

            foreach (var font in _ownedFonts)
            {
                font.Dispose();
            }

            _ownedFonts.Clear();
        }

        base.Dispose(disposing);
    }

    private Font TrackFont(Font font)
    {
        _ownedFonts.Add(font);
        return font;
    }

    private sealed class DriveComboItem(UsbVolumeInfo volume)
    {
        public UsbVolumeInfo Volume { get; } = volume;

        public override string ToString() =>
            $"{Volume.DriveSelector ?? "(No letter)"} — Disk {Volume.DiskNumber} — {Volume.EffectiveModel} ({UsbVolumeInfo.FormatBytes(Volume.EffectiveSizeBytes)}, {Volume.FileSystem}, S/N: {Volume.EffectiveSerial})";
    }
}
