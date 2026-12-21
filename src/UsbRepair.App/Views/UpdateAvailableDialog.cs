using UsbRepair.Core.Models;

namespace UsbRepair.App.Views;

/// <summary>
/// Displays available update details (version diff, release title, install method, SHA-256 guarantee,
/// and release notes) before downloading and launching an update.
/// </summary>
public sealed class UpdateAvailableDialog : Form
{
    private readonly List<Font> _ownedFonts = [];

    public UpdateAvailableDialog(Version currentVersion, AppUpdateInfo update, bool willUseMsi)
    {
        ArgumentNullException.ThrowIfNull(currentVersion);
        ArgumentNullException.ThrowIfNull(update);

        Text = $"Update Available — v{update.LatestVersion}";
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.Sizable;
        MinimizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(640, 470);
        MinimumSize = new Size(540, 380);
        Font = TrackFont(new Font("Segoe UI", 9.5f));

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16),
            ColumnCount = 1,
            RowCount = 5,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var heading = new Label
        {
            Text = update.ReleaseTitle,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            ForeColor = Color.FromArgb(22, 62, 128),
            AutoSize = false,
            Height = 26,
            AutoEllipsis = true,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
        };
        layout.Controls.Add(heading, 0, 0);

        var methodText = willUseMsi
            ? $"Windows Installer In-Place Upgrade ({update.MsiFileName})"
            : $"Portable Executable Self-Update ({update.ExeFileName ?? update.MsiFileName})";

        var metaLabel = new Label
        {
            Text = $"Installed version: v{currentVersion}   →   Latest version: v{update.LatestVersion}\r\n" +
                   $"Update method: {methodText}",
            AutoSize = false,
            Height = 40,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 4, 0, 6),
        };
        layout.Controls.Add(metaLabel, 0, 1);

        var securityNote = new Label
        {
            Text = "Security: The downloaded package will be cryptographically verified against SHA256SUMS.txt from GitHub Releases before installation. USB Repair Tool will close automatically to complete the update.",
            AutoSize = false,
            Height = 40,
            Dock = DockStyle.Fill,
            BackColor = SystemColors.Info,
            ForeColor = SystemColors.InfoText,
            BorderStyle = BorderStyle.FixedSingle,
            Padding = new Padding(8, 4, 8, 4),
            TextAlign = ContentAlignment.MiddleLeft,
            Margin = new Padding(0, 0, 0, 8),
        };
        layout.Controls.Add(securityNote, 0, 2);

        var notesBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            WordWrap = true,
            Font = TrackFont(new Font("Consolas", 9f)),
            BackColor = SystemColors.Window,
            Text = string.IsNullOrWhiteSpace(update.ReleaseNotes)
                ? $"Release {update.TagName} is available on GitHub."
                : update.ReleaseNotes.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", Environment.NewLine, StringComparison.Ordinal),
        };
        layout.Controls.Add(notesBox, 0, 3);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true,
            Margin = new Padding(0, 12, 0, 0),
        };

        var laterButton = new Button
        {
            Text = "Later",
            DialogResult = DialogResult.Cancel,
            Width = 100,
            Height = 32,
        };

        var installButton = new Button
        {
            Text = "Download && Install Update",
            DialogResult = DialogResult.OK,
            Width = 185,
            Height = 32,
        };

        buttons.Controls.Add(laterButton);
        buttons.Controls.Add(installButton);
        layout.Controls.Add(buttons, 0, 4);

        Controls.Add(layout);
        AcceptButton = installButton;
        CancelButton = laterButton;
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
