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
    private readonly string _auditLogPath;
    private readonly TextBox _filterBox;
    private readonly ListView _entriesListView;
    private readonly Label _countLabel;
    private List<AuditLogEntry> _allEntries = [];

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
        Font = new Font("Segoe UI", 9.5f);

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
            Font = new Font(Font, FontStyle.Bold),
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
        refreshBtn.Click += (_, _) => LoadEntries();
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

        LoadEntries();
    }

    private void LoadEntries()
    {
        var loaded = new List<AuditLogEntry>();
        if (File.Exists(_auditLogPath))
        {
            try
            {
                using var fs = new FileStream(_auditLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var reader = new StreamReader(fs);
                while (reader.ReadLine() is { } line)
                {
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

        // Show newest events first for fast technician diagnostics.
        loaded.Reverse();
        _allEntries = loaded;
        PopulateFilteredList();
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
            var item = new ListViewItem(e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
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
        _countLabel.Text = $"Showing {filtered.Count} of {_allEntries.Count} audit event(s).";
    }

    private void OpenAuditFolder()
    {
        try
        {
            var dir = Path.GetDirectoryName(_auditLogPath);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = File.Exists(_auditLogPath) ? $"/select,\"{_auditLogPath}\"" : $"\"{dir}\"",
                    UseShellExecute = true,
                });
            }
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
        {
            MessageBox.Show(this, $"Could not open folder: {ex.Message}", "Audit Log", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
}
