using UsbRepair.Core.Models;
using UsbRepair.Core.Services;

namespace UsbRepair.App.Presenters;

public sealed record FormatDialogResult(
    TargetFileSystem FileSystem,
    string VolumeLabel,
    bool QuickFormat,
    string ConfirmationToken,
    uint? AllocationUnitSizeBytes = null);

public sealed record WipeDialogResult(
    TargetFileSystem FileSystem,
    string VolumeLabel,
    bool UseGpt,
    string ConfirmationToken,
    uint? AllocationUnitSizeBytes = null);

public sealed record UnhideConfirmResult(
    bool Confirmed,
    bool DeleteFlaggedShortcuts);

/// <summary>
/// Passive view abstraction for <see cref="MainPresenter"/>.
/// Keeping the Form passive allows all presenter flows to be unit-tested without WinForms handles.
/// </summary>
public interface IMainView
{
    UsbVolumeInfo? SelectedVolume { get; }
    IReadOnlyList<UsbVolumeInfo> DisplayedVolumes { get; }
    string CurrentLogText { get; }

    void SetVolumes(IReadOnlyList<UsbVolumeInfo> volumes);
    void SetBusy(bool isBusy, string statusText);
    void SetStatus(string statusText);
    void SetProgress(double? percent);
    void SetAuditLogPath(string path);
    void AppendLog(string message);
    void ClearLog();

    string? PromptSaveImagePath(UsbVolumeInfo volume);
    bool ConfirmImageWholeDisk(UsbVolumeInfo volume) => true;
    bool ConfirmResumeExistingImage(string imagePath);
    string? PromptExportReportPath();
    void OpenAuditLogViewer(string auditLogPath);
    void OpenAntivirusScanner(RepairService repairService, IReadOnlyList<UsbVolumeInfo> volumes, UsbVolumeInfo? selectedVolume);
    bool ConfirmDeepBadSectorRecovery(UsbVolumeInfo volume);
    bool ConfirmImageBeforeRepairOffer(UsbVolumeInfo volume);
    UnhideConfirmResult ConfirmUnhidePlan(UnhidePreparation preparation);
    FormatDialogResult? PromptFormatConfirmation(UsbVolumeInfo volume);
    WipeDialogResult? PromptWipeConfirmation(UsbVolumeInfo volume);
    bool ConfirmInstallUpdate(Version currentVersion, AppUpdateInfo update, bool willUseMsi);
    void RequestApplicationExit();

    void ShowInfo(string title, string message);
    void ShowWarning(string title, string message);
    void ShowError(string title, string message);
}
