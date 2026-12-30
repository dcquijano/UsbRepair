using System.Windows.Forms;
using UsbRepair.App.Views;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

[Collection("WinForms")]
public sealed class DialogsAndSecurityTests
{
    [Fact]
    public void Win32AuthenticodeVerifier_HandlesMissingAndUnsignedFiles()
    {
        var verifier = new Win32AuthenticodeVerifier();

        var missing = verifier.VerifyFile(Path.Combine(Path.GetTempPath(), $"does-not-exist-{Guid.NewGuid():N}.exe"));
        Assert.Equal(AuthenticodeStatus.InvalidOrUntrusted, missing.Status);

        var tempFile = Path.Combine(Path.GetTempPath(), $"unsigned-{Guid.NewGuid():N}.bin");
        try
        {
            File.WriteAllText(tempFile, "plain unsigned bytes");
            var unsigned = verifier.VerifyFile(tempFile);
            Assert.Equal(AuthenticodeStatus.NotSigned, unsigned.Status);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public void Win32AuthenticodeVerifier_ExtractsSignerSubjectAndThumbprintFromSignedSystemDll()
    {
        var kernel32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        if (!File.Exists(kernel32))
        {
            return;
        }

        var verifier = new Win32AuthenticodeVerifier();
        var result = verifier.VerifyFile(kernel32);

        Assert.Equal(AuthenticodeStatus.ValidSignature, result.Status);
        Assert.False(string.IsNullOrWhiteSpace(result.SignerSubject));
        Assert.False(string.IsNullOrWhiteSpace(result.SignerThumbprint));
        Assert.Equal(40, result.SignerThumbprint!.Length);
    }

    [Fact]
    public void MainForm_DoesNotAutoSelectDifferentDriveWhenSelectedDriveDisappears()
    {
        RunOnStaThread(() =>
        {
            using var form = new MainForm();
            form.CreateControl();
            var listViewField = typeof(MainForm).GetField("_drivesListView", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
            var listView = Assert.IsType<ListView>(listViewField!.GetValue(form));
            _ = listView.Handle; // WinForms ListView.SelectedItems requires a created native handle.

            var driveA = TestVolumes.SafeUsbFlash(driveLetter: 'E');
            var driveB = TestVolumes.SafeUsbSsd(driveLetter: 'F');

            form.SetVolumes([driveA, driveB]);
            Assert.NotNull(form.SelectedVolume);
            Assert.Equal(driveA.DiskUniqueId, form.SelectedVolume.DiskUniqueId);

            // Simulate driveA being unplugged while driveB remains.
            form.SetVolumes([driveB]);
            Assert.Null(form.SelectedVolume);
        });
    }

    [Fact]
    public void FormatConfirmDialog_NeverUsesAcceptButtonAndDisablesExecuteByDefault()
    {
        RunOnStaThread(() =>
        {
            var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
            using var dialog = new FormatConfirmDialog(usb, isDiskWipe: false);
            dialog.CreateControl();

            Assert.Null(dialog.AcceptButton);
            var formatBtn = FindButton(dialog, "Format Volume");
            Assert.NotNull(formatBtn);
            Assert.False(formatBtn.Enabled);
        });
    }

    [Fact]
    public void UnhidePreviewDialog_UnchecksShortcutDeletionByDefault()
    {
        RunOnStaThread(() =>
        {
            var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
            var plan = new UnhidePlan(
                usb.ToIdentity(),
                @"E:\",
                [new UnhidePreviewItem(@"E:\Docs", "Docs", true, FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System, FileAttributes.Directory, true)],
                [],
                [@"E:\Docs.lnk"]);
            var prep = new UnhidePreparation(new MalwareScanResult(MalwareScanStatus.Clean, 0, "MpCmdRun.exe", "Clean"), plan);

            using var dialog = new UnhidePreviewDialog(prep);
            dialog.CreateControl();

            Assert.Null(dialog.AcceptButton);
            Assert.False(dialog.DeleteFlaggedShortcuts);
        });
    }

    private static Button? FindButton(Control root, string text)
    {
        foreach (Control c in root.Controls)
        {
            if (c is Button b && b.Text == text)
            {
                return b;
            }

            var nested = FindButton(c, text);
            if (nested is not null)
            {
                return nested;
            }
        }

        return null;
    }

    private static void RunOnStaThread(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (failure is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
        }
    }
}
