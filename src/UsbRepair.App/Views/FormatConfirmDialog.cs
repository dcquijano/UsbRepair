using UsbRepair.App.Presenters;
using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Validation;

namespace UsbRepair.App.Views;

/// <summary>
/// High-friction confirmation dialog for formatting a USB volume or wiping an entire USB disk.
/// Displays hardware model, size, serial number, bus type, disk number, and volume GUID,
/// steers > 32 GB volumes to exFAT, requires typing the drive letter (or WIPE DISK N),
/// and never sets the destructive button as <c>AcceptButton</c>.
/// </summary>
public sealed class FormatConfirmDialog : Form
{
    private readonly List<Font> _ownedFonts = [];
    private readonly UsbVolumeInfo _volume;
    private readonly bool _isDiskWipe;

    private readonly ComboBox _fileSystemCombo;
    private readonly ComboBox _allocationUnitCombo;
    private readonly Label _fileSystemHintLabel;
    private readonly TextBox _labelBox;
    private readonly CheckBox _quickOrGptCheckBox;
    private readonly Label _sizeWarningLabel;
    private readonly TextBox _confirmBox;
    private readonly Label _validationHintLabel;
    private readonly Button _executeButton;
    private readonly Button _cancelButton;

    public FormatDialogResult? FormatResult { get; private set; }
    public WipeDialogResult? WipeResult { get; private set; }

    public FormatConfirmDialog(UsbVolumeInfo volume, bool isDiskWipe)
    {
        ArgumentNullException.ThrowIfNull(volume);
        _volume = volume;
        _isDiskWipe = isDiskWipe;

        Text = isDiskWipe
            ? $"Confirm Full Disk Wipe — Disk {volume.DiskNumber}"
            : $"Confirm Volume Format — {volume.DriveSelector ?? $"Disk {volume.DiskNumber}"}";

        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(575, 520);
        Font = TrackFont(new Font("Segoe UI", 9.5f));

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16),
            ColumnCount = 2,
            RowCount = 11,
            AutoSize = false,
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 145));
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var banner = new Label
        {
            Text = isDiskWipe
                ? "WARNING: ALL PARTITIONS AND DATA ON THIS ENTIRE PHYSICAL USB DISK WILL BE PERMANENTLY ERASED."
                : "WARNING: ALL DATA ON THIS USB VOLUME WILL BE PERMANENTLY ERASED.",
            ForeColor = Color.DarkRed,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            AutoSize = true,
            MaximumSize = new Size(520, 0),
            Margin = new Padding(0, 0, 0, 10),
        };
        root.Controls.Add(banner, 0, 0);
        root.SetColumnSpan(banner, 2);

        var detailsBox = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = SystemColors.Info,
            Font = TrackFont(new Font("Consolas", 9f)),
            Height = 112,
            Dock = DockStyle.Fill,
            TabStop = false,
            Text = string.Join(Environment.NewLine,
                $"Model:        {volume.EffectiveModel}",
                $"Size:         {UsbVolumeInfo.FormatBytes(volume.EffectiveSizeBytes)} ({volume.EffectiveSizeBytes:N0} bytes)",
                $"Serial:       {volume.EffectiveSerial}",
                $"Bus Type:     {volume.BusType.ToDisplayName()} (Disk #{volume.DiskNumber})",
                $"Drive Letter: {volume.DriveSelector ?? "(none)"} | Current FS: {volume.FileSystem} | Label: {volume.FileSystemLabel}",
                $"Volume GUID:  {volume.VolumeGuid ?? "(none)"}"),
            Margin = new Padding(0, 0, 0, 12),
        };
        root.Controls.Add(detailsBox, 0, 1);
        root.SetColumnSpan(detailsBox, 2);

        root.Controls.Add(new Label { Text = "File System:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 2);
        _fileSystemCombo = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Dock = DockStyle.Fill,
        };
        _fileSystemCombo.Items.AddRange(["exFAT (Recommended for >32 GB)", "NTFS", "FAT32 (Max 32 GB)"]);
        // Default to exFAT for large drives (>32 GB), or exFAT generally as safest cross-platform USB default.
        _fileSystemCombo.SelectedIndex = 0;
        _fileSystemCombo.SelectedIndexChanged += (_, _) => UpdateValidationState();
        root.Controls.Add(_fileSystemCombo, 1, 2);

        _fileSystemHintLabel = new Label
        {
            ForeColor = SystemColors.GrayText,
            AutoSize = true,
            MaximumSize = new Size(525, 0),
            Font = TrackFont(new Font(Font.FontFamily, 8.5f)),
            Margin = new Padding(0, 2, 0, 4),
        };
        root.Controls.Add(_fileSystemHintLabel, 0, 3);
        root.SetColumnSpan(_fileSystemHintLabel, 2);

        _sizeWarningLabel = new Label
        {
            ForeColor = Color.DarkOrange,
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            AutoSize = true,
            MaximumSize = new Size(525, 0),
            Visible = false,
            Margin = new Padding(0, 2, 0, 4),
        };
        root.Controls.Add(_sizeWarningLabel, 0, 4);
        root.SetColumnSpan(_sizeWarningLabel, 2);

        root.Controls.Add(new Label { Text = "Volume Label:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 5);
        _labelBox = new TextBox
        {
            Dock = DockStyle.Fill,
            MaxLength = 32,
            Text = string.IsNullOrWhiteSpace(volume.FileSystemLabel) ? "USB_DRIVE" : volume.FileSystemLabel,
        };
        _labelBox.TextChanged += (_, _) => UpdateValidationState();
        root.Controls.Add(_labelBox, 1, 5);

        root.Controls.Add(new Label { Text = "Cluster Size:", Anchor = AnchorStyles.Left, AutoSize = true }, 0, 6);
        _allocationUnitCombo = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Dock = DockStyle.Fill,
        };
        _allocationUnitCombo.Items.AddRange([
            "Default (Recommended)",
            "4 KB (4096 bytes)",
            "16 KB (16384 bytes)",
            "32 KB (32768 bytes)",
            "64 KB (65536 bytes)",
            "128 KB (131072 bytes)",
        ]);
        _allocationUnitCombo.SelectedIndex = 0;
        root.Controls.Add(_allocationUnitCombo, 1, 6);

        _quickOrGptCheckBox = new CheckBox
        {
            AutoSize = true,
            Checked = !isDiskWipe || volume.DiskSizeBytes > 2UL * 1024 * 1024 * 1024 * 1024,
            Text = isDiskWipe
                ? "Use GPT partition table (unchecked = MBR for maximum legacy compatibility)"
                : "Quick Format (uncheck for full zero-fill format)",
            Margin = new Padding(0, 6, 0, 10),
        };
        root.Controls.Add(_quickOrGptCheckBox, 0, 7);
        root.SetColumnSpan(_quickOrGptCheckBox, 2);

        var expectedToken = GetExpectedConfirmationDisplay();
        var confirmPrompt = new Label
        {
            Text = $"Type {expectedToken} below to enable the destructive action:",
            Font = TrackFont(new Font(Font, FontStyle.Bold)),
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 4),
        };
        root.Controls.Add(confirmPrompt, 0, 8);
        root.SetColumnSpan(confirmPrompt, 2);

        _confirmBox = new TextBox
        {
            Dock = DockStyle.Fill,
            PlaceholderText = expectedToken,
        };
        _confirmBox.TextChanged += (_, _) => UpdateValidationState();
        root.Controls.Add(_confirmBox, 0, 9);
        root.SetColumnSpan(_confirmBox, 2);

        _validationHintLabel = new Label
        {
            ForeColor = Color.Firebrick,
            AutoSize = true,
            MaximumSize = new Size(340, 0),
            Anchor = AnchorStyles.Left,
        };

        var buttonPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true,
            Margin = new Padding(0, 12, 0, 0),
        };

        _cancelButton = new Button
        {
            Text = "Cancel",
            DialogResult = DialogResult.Cancel,
            Width = 100,
            Height = 32,
        };

        _executeButton = new Button
        {
            Text = isDiskWipe ? "Wipe Disk" : "Format Volume",
            Enabled = false,
            BackColor = Color.Firebrick,
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Width = 135,
            Height = 32,
        };
        _executeButton.Click += OnExecuteClicked;

        buttonPanel.Controls.Add(_cancelButton);
        buttonPanel.Controls.Add(_executeButton);

        var footerRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
        };
        footerRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55));
        footerRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));
        footerRow.Controls.Add(_validationHintLabel, 0, 0);
        footerRow.Controls.Add(buttonPanel, 1, 0);

        root.Controls.Add(footerRow, 0, 10);
        root.SetColumnSpan(footerRow, 2);

        Controls.Add(root);

        // CRITICAL SAFETY RULE: NEVER put Format or Wipe on the default AcceptButton.
        AcceptButton = null;
        CancelButton = _cancelButton;

        UpdateValidationState();
    }

    private TargetFileSystem SelectedFileSystem => _fileSystemCombo.SelectedIndex switch
    {
        1 => TargetFileSystem.Ntfs,
        2 => TargetFileSystem.Fat32,
        _ => TargetFileSystem.ExFat,
    };

    private uint? SelectedAllocationUnitSize => _allocationUnitCombo.SelectedIndex switch
    {
        1 => 4096u,
        2 => 16384u,
        3 => 32768u,
        4 => 65536u,
        5 => 131072u,
        _ => null,
    };

    private string GetExpectedConfirmationDisplay()
    {
        if (_isDiskWipe)
        {
            return $"WIPE DISK {_volume.DiskNumber}";
        }

        return _volume.DriveSelector is not null
            ? _volume.DriveSelector
            : $"DISK {_volume.DiskNumber}";
    }

    private void UpdateValidationState()
    {
        var fs = SelectedFileSystem;
        _fileSystemHintLabel.Text = fs switch
        {
            TargetFileSystem.ExFat => "exFAT: Best for USB flash drives and external SSDs >32 GB; supports files larger than 4 GB across Windows, macOS, and Linux.",
            TargetFileSystem.Ntfs => "NTFS: Full Windows journaling, permissions, and large-file support; best for Windows-only external SSDs/HDDs.",
            TargetFileSystem.Fat32 => "FAT32: Maximum compatibility with legacy TVs, car stereos, and UEFI boot drives (4 GB max file size, 32 GB max volume limit).",
            _ => string.Empty,
        };

        var fsSizeCheck = SafetyGuard.ValidateFileSystemForSize(_volume, fs, allowOverride: false);
        _sizeWarningLabel.Visible = !fsSizeCheck.IsSafe;
        _sizeWarningLabel.Text = fsSizeCheck.IsSafe ? string.Empty : fsSizeCheck.Summary;

        string? labelError = null;
        try
        {
            _ = InputValidator.ValidateVolumeLabel(_labelBox.Text, fs);
        }
        catch (ArgumentException ex)
        {
            labelError = ex.Message;
        }

        var confirmCheck = _isDiskWipe
            ? SafetyGuard.ValidateWipeConfirmation(_volume, _confirmBox.Text)
            : SafetyGuard.ValidateFormatConfirmation(_volume, _confirmBox.Text);

        var isReady = fsSizeCheck.IsSafe && labelError is null && confirmCheck.IsSafe;
        _executeButton.Enabled = isReady;

        if (!fsSizeCheck.IsSafe)
        {
            _validationHintLabel.Text = "Select exFAT or NTFS for drives over 32 GB.";
        }
        else if (labelError is not null)
        {
            _validationHintLabel.Text = labelError;
        }
        else if (!confirmCheck.IsSafe)
        {
            _validationHintLabel.Text = $"Waiting for confirmation ({GetExpectedConfirmationDisplay()}).";
        }
        else
        {
            _validationHintLabel.Text = string.Empty;
        }
    }

    private void OnExecuteClicked(object? sender, EventArgs e)
    {
        var fs = SelectedFileSystem;
        var label = InputValidator.ValidateVolumeLabel(_labelBox.Text, fs);

        if (_isDiskWipe)
        {
            WipeResult = new WipeDialogResult(fs, label, _quickOrGptCheckBox.Checked, _confirmBox.Text.Trim(), SelectedAllocationUnitSize);
        }
        else
        {
            FormatResult = new FormatDialogResult(fs, label, _quickOrGptCheckBox.Checked, _confirmBox.Text.Trim(), SelectedAllocationUnitSize);
        }

        DialogResult = DialogResult.OK;
        Close();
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
