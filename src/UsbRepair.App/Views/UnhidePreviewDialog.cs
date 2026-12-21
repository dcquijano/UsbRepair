using UsbRepair.Core.Models;
using UsbRepair.Core.Services;

namespace UsbRepair.App.Views;

/// <summary>
/// Shows Defender pre-scan findings, suspicious shortcut-virus <c>.lnk</c> warnings,
/// skipped OS protected folders, and the exact list of hidden/system files that will be modified.
/// </summary>
public sealed class UnhidePreviewDialog : Form
{
    private readonly List<Font> _ownedFonts = [];
    private readonly CheckBox _deleteShortcutsCheckBox;

    public bool DeleteFlaggedShortcuts => _deleteShortcutsCheckBox.Checked;

    public UnhidePreviewDialog(UnhidePreparation preparation)
    {
        ArgumentNullException.ThrowIfNull(preparation);

        var plan = preparation.Plan;
        Text = $"Preview Unhide Changes — {plan.VolumeRoot}";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.Sizable;
        MinimizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(760, 560);
        MinimumSize = new Size(640, 460);
        Font = TrackFont(new Font("Segoe UI", 9.5f));

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(14),
            ColumnCount = 1,
            RowCount = 7,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var introDescription = new Label
        {
            Text = "Review the files and folders below before restoring visibility. Only Hidden and System attributes on user items are removed; Windows metadata folders (System Volume Information, $RECYCLE.BIN) and symbolic links are skipped automatically.",
            AutoSize = true,
            MaximumSize = new Size(710, 0),
            ForeColor = SystemColors.ControlDarkDark,
            Margin = new Padding(0, 0, 0, 8),
        };
        layout.Controls.Add(introDescription, 0, 0);

        var malwareText = preparation.MalwareScan is { } scan
            ? $"Windows Defender Pre-Scan ({scan.Status}): {scan.Summary}"
            : "Windows Defender Pre-Scan: Skipped";

        var malwareLabel = new Label
        {
            Text = malwareText,
            AutoSize = true,
            MaximumSize = new Size(710, 0),
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            ForeColor = preparation.MalwareScan?.Status switch
            {
                MalwareScanStatus.Clean => Color.DarkGreen,
                MalwareScanStatus.ThreatsDetectedAndRemediated or MalwareScanStatus.ThreatsDetected => Color.DarkRed,
                _ => Color.DarkGoldenrod,
            },
            Margin = new Padding(0, 0, 0, 8),
        };
        layout.Controls.Add(malwareLabel, 0, 1);

        var shortcutWarning = new Label
        {
            Visible = plan.SuspiciousShortcuts.Count > 0,
            AutoSize = true,
            MaximumSize = new Size(710, 0),
            ForeColor = Color.DarkRed,
            Text = plan.SuspiciousShortcuts.Count > 0
                ? $"Shortcut-virus indicator: Found {plan.SuspiciousShortcuts.Count} .lnk file(s) shadowing hidden items ({string.Join(", ", plan.SuspiciousShortcuts.Take(5).Select(Path.GetFileName))}). Do NOT open suspicious .lnk shortcuts; delete them manually after verifying Defender results."
                : string.Empty,
            Margin = new Padding(0, 0, 0, 8),
        };
        layout.Controls.Add(shortcutWarning, 0, 2);

        var summaryLabel = new Label
        {
            AutoSize = true,
            Text = $"Items to strip Hidden/System attributes: {plan.ItemsToUnhide.Count}   |   Protected OS paths skipped: {plan.SkippedProtectedPaths.Count}",
            Margin = new Padding(0, 0, 0, 8),
        };
        layout.Controls.Add(summaryLabel, 0, 3);

        var listView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
        };
        listView.Columns.Add("Relative Path", 310);
        listView.Columns.Add("Type", 75);
        listView.Columns.Add("Current Attributes", 145);
        listView.Columns.Add("New Attributes", 130);
        listView.Columns.Add("Shortcut Alert", 90);

        listView.BeginUpdate();
        foreach (var item in plan.ItemsToUnhide)
        {
            var lvi = new ListViewItem(item.RelativePath);
            lvi.SubItems.Add(item.IsDirectory ? "Folder" : "File");
            lvi.SubItems.Add(item.CurrentAttributes.ToString());
            lvi.SubItems.Add(item.ProposedAttributes.ToString());
            lvi.SubItems.Add(item.HasSuspiciousShortcutSibling ? "YES (.lnk)" : "");
            if (item.HasSuspiciousShortcutSibling)
            {
                lvi.BackColor = Color.MistyRose;
            }

            listView.Items.Add(lvi);
        }
        listView.EndUpdate();
        layout.Controls.Add(listView, 0, 4);

        _deleteShortcutsCheckBox = new CheckBox
        {
            Visible = plan.SuspiciousShortcuts.Count > 0,
            Checked = false,
            AutoSize = true,
            ForeColor = Color.DarkRed,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            Text = $"Also safely delete {plan.SuspiciousShortcuts.Count} flagged shortcut-virus .lnk clone(s) (logged to audit.jsonl)",
            Margin = new Padding(0, 8, 0, 2),
        };
        layout.Controls.Add(_deleteShortcutsCheckBox, 0, 5);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true,
            Margin = new Padding(0, 10, 0, 0),
        };

        var cancelButton = new Button
        {
            Text = "Cancel",
            DialogResult = DialogResult.Cancel,
            Width = 100,
            Height = 32,
        };

        var applyButton = new Button
        {
            Text = $"Apply Unhide ({plan.ItemsToUnhide.Count})",
            DialogResult = DialogResult.OK,
            Enabled = plan.HasChanges,
            Width = 165,
            Height = 32,
        };

        _deleteShortcutsCheckBox.CheckedChanged += (_, _) =>
        {
            applyButton.Enabled = plan.HasChanges || _deleteShortcutsCheckBox.Checked;
        };

        buttons.Controls.Add(cancelButton);
        buttons.Controls.Add(applyButton);
        layout.Controls.Add(buttons, 0, 6);

        Controls.Add(layout);
        AcceptButton = null;
        CancelButton = cancelButton;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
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
}
