using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using UsbRepair.Core.Models;

namespace UsbRepair.App.Views;

/// <summary>
/// Built-in technician viewer for the append-only JSONL audit log (<c>audit.jsonl</c>),
/// supporting instant filtering, refresh, and opening the containing folder in Explorer.
/// </summary>
public sealed class AuditLogViewerDialog : Form
{
    private const int MaxDisplayedEntries = 5000;

    private readonly string _auditLogPath;
    private readonly TextBox _filterBox;
    private readonly ListView _entriesListView;
    private readonly Label _countLabel;
    private readonly List<Font> _ownedFonts = [];
    private List<AuditLogEntry> _allEntries = [];
    private CancellationTokenSource? _loadCts;
    private bool _wasTruncated;

    public AuditLogViewerDialog(string auditLogPath)
    {
        ArgumentNullException.ThrowIfNull(auditLogPath);
        _auditLogPath = auditLogPath;

        Text = "Audit Log Viewer — USB Repair Tool";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.Sizable;
        MinimizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(940, 560);
        MinimumSize = new Size(760, 440);
        Font = TrackFont(new Font("Segoe UI", 9.5f));

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ColumnCount = 1,
            RowCount = 4,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var pathLabel = new Label
        {
            Text = $"Audit Log File: {_auditLogPath}",
            Dock = DockStyle.Fill,
            AutoSize = false,
            AutoEllipsis = true,
            Height = 24,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            TextAlign = ContentAlignment.MiddleLeft,
        };
        layout.Controls.Add(pathLabel, 0, 0);

        var toolbar = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 4,
            RowCount = 1,
            AutoSize = true,
            Margin = new Padding(0, 6, 0, 8),
        };
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        toolbar.Controls.Add(new Label
        {
            Text = "Filter:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Padding = new Padding(0, 4, 6, 0),
        }, 0, 0);

        _filterBox = new TextBox
        {
            Dock = DockStyle.Fill,
            PlaceholderText = "Search by action, serial number, drive letter, outcome, or details...",
        };
        _filterBox.TextChanged += (_, _) => PopulateFilteredList();
        toolbar.Controls.Add(_filterBox, 1, 0);

        var refreshBtn = new Button { Text = "Refresh", Width = 90, Height = 28, Margin = new Padding(8, 0, 6, 0) };
        refreshBtn.Click += async (_, _) => await LoadEntriesAsync().ConfigureAwait(true);
        toolbar.Controls.Add(refreshBtn, 2, 0);

        var openFolderBtn = new Button { Text = "Open Folder", Width = 105, Height = 28 };
        openFolderBtn.Click += (_, _) => OpenAuditFolder();
        toolbar.Controls.Add(openFolderBtn, 3, 0);

        layout.Controls.Add(toolbar, 0, 1);

        _entriesListView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
        };
        _entriesListView.Columns.Add("Local Time", 145);
        _entriesListView.Columns.Add("Action", 130);
        _entriesListView.Columns.Add("Outcome", 135);
        _entriesListView.Columns.Add("Disk #", 55);
        _entriesListView.Columns.Add("Drive", 55);
        _entriesListView.Columns.Add("Serial", 125);
        _entriesListView.Columns.Add("Command / Details", 265);
        _entriesListView.DoubleClick += (_, _) => ShowSelectedEntryDetails();
        layout.Controls.Add(_entriesListView, 0, 2);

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

        _countLabel = new Label
        {
            Text = "0 entries",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            ForeColor = SystemColors.GrayText,
        };
        var closeBtn = new Button { Text = "Close", DialogResult = DialogResult.OK, Width = 95, Height = 30 };

        footer.Controls.Add(_countLabel, 0, 0);
        footer.Controls.Add(closeBtn, 1, 0);
        layout.Controls.Add(footer, 0, 3);

        Controls.Add(layout);
        CancelButton = closeBtn;

        Shown += async (_, _) => await LoadEntriesAsync().ConfigureAwait(true);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _loadCts?.Cancel();
            _loadCts?.Dispose();
            _loadCts = null;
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

    private async Task LoadEntriesAsync()
    {
        _loadCts?.Cancel();
        _loadCts?.Dispose();
        var cts = new CancellationTokenSource();
        _loadCts = cts;

        _countLabel.Text = "Loading audit log...";
        try
        {
            var (loaded, truncated) = await Task.Run(() => ReadEntries(_auditLogPath, cts.Token), cts.Token)
                .ConfigureAwait(true);
            if (IsDisposed || cts.IsCancellationRequested)
            {
                return;
            }

            _allEntries = loaded;
            _wasTruncated = truncated;
            PopulateFilteredList();
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static (List<AuditLogEntry> Entries, bool Truncated) ReadEntries(string logPath, CancellationToken ct)
    {
        var loaded = new List<AuditLogEntry>();
        if (File.Exists(logPath))
        {
            try
            {
                using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var reader = new StreamReader(fs);
                while (reader.ReadLine() is { } line)
                {
                    ct.ThrowIfCancellationRequested();
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    try
                    {
                        var entry = JsonSerializer.Deserialize<AuditLogEntry>(line);
                        if (entry is not null)
                        {
                            loaded.Add(entry);
                        }
                    }
                    catch (JsonException)
                    {
                    }
                }
            }
            catch (IOException)
            {
            }
        }

        loaded.Reverse();
        var truncated = loaded.Count > MaxDisplayedEntries;
        if (truncated)
        {
            loaded.RemoveRange(MaxDisplayedEntries, loaded.Count - MaxDisplayedEntries);
        }

        return (loaded, truncated);
    }

    private void PopulateFilteredList()
    {
        var query = _filterBox.Text.Trim();
        var filtered = string.IsNullOrEmpty(query)
            ? _allEntries
            : _allEntries.Where(e =>
                e.Action.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                e.Outcome.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                e.DiskSerial.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                (e.DriveLetter?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false) ||
                e.CommandSummary.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                (e.Details?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false)).ToList();

        _entriesListView.BeginUpdate();
        _entriesListView.Items.Clear();

        foreach (var e in filtered)
        {
            var item = new ListViewItem(e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))
            {
                Tag = e,
            };
            item.SubItems.Add(e.Action);
            item.SubItems.Add(e.Outcome);
            item.SubItems.Add(e.DiskNumber.ToString(CultureInfo.InvariantCulture));
            item.SubItems.Add(e.DriveLetter ?? "(None)");
            item.SubItems.Add(e.DiskSerial);
            item.SubItems.Add(string.IsNullOrWhiteSpace(e.Details)
                ? e.CommandSummary
                : $"{e.CommandSummary} — {e.Details}");

            if (e.Outcome.Contains("Blocked", StringComparison.OrdinalIgnoreCase) ||
                e.Outcome.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
                e.Outcome.Contains("Rejected", StringComparison.OrdinalIgnoreCase))
            {
                item.BackColor = Color.MistyRose;
            }
            else if (e.Outcome.Contains("Cancelled", StringComparison.OrdinalIgnoreCase) ||
                     e.Outcome.Contains("BadSectors", StringComparison.OrdinalIgnoreCase))
            {
                item.BackColor = Color.LemonChiffon;
            }

            _entriesListView.Items.Add(item);
        }

        _entriesListView.EndUpdate();
        var truncationNote = _wasTruncated ? $" (capped to newest {MaxDisplayedEntries:N0})" : string.Empty;
        _countLabel.Text = $"Showing {filtered.Count} of {_allEntries.Count} audit event(s){truncationNote}. Double-click a row to view full details.";
    }

    private void ShowSelectedEntryDetails()
    {
        if (_entriesListView.SelectedItems.Count == 0 ||
            _entriesListView.SelectedItems[0].Tag is not AuditLogEntry entry)
        {
            return;
        }

        var text = string.Join(
            Environment.NewLine,
            $"Timestamp (UTC): {entry.TimestampUtc:O}",
            $"Action:          {entry.Action}",
            $"Outcome:         {entry.Outcome}",
            $"Disk #:          {entry.DiskNumber}",
            $"Disk UniqueId:   {entry.DiskUniqueId}",
            $"Disk Serial:     {entry.DiskSerial}",
            $"Drive Letter:    {entry.DriveLetter ?? "(None)"}",
            $"Volume GUID:     {entry.VolumeGuid ?? "(None)"}",
            $"Command:         {entry.CommandSummary}",
            $"Details:         {entry.Details ?? "(None)"}");

        try
        {
            Clipboard.SetText(text);
            MessageBox.Show(
                this,
                text + Environment.NewLine + Environment.NewLine + "(Copied to clipboard.)",
                "Audit Log Entry Details",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            MessageBox.Show(this, text, "Audit Log Entry Details", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    private void OpenAuditFolder()
    {
        try
        {
            var dir = Path.GetDirectoryName(_auditLogPath);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
            {
                var explorerPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                    "explorer.exe");
                var safePath = _auditLogPath.Replace("\"", string.Empty, StringComparison.Ordinal);
                var safeDir = dir.Replace("\"", string.Empty, StringComparison.Ordinal);

                var psi = new ProcessStartInfo
                {
                    FileName = explorerPath,
                    UseShellExecute = false,
                };

                if (File.Exists(_auditLogPath))
                {
                    psi.ArgumentList.Add($"/select,{safePath}");
                }
                else
                {
                    psi.ArgumentList.Add(safeDir);
                }

                Process.Start(psi);
            }
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
        {
            MessageBox.Show(this, $"Could not open folder: {ex.Message}", "Audit Log", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
}
