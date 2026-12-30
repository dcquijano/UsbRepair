using System.Reflection;
using System.Windows.Forms;
using UsbRepair.App.Views;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

[CollectionDefinition("WinForms", DisableParallelization = true)]
public sealed class WinFormsStaTestGroup;

[Collection("WinForms")]
public sealed class MainFormLayoutTests
{
    [Fact]
    public void MainForm_AllRightEdgeControlsStayInsideClientWidthWithLongDescription()
    {
        RunOnStaThread(() =>
        {
            using var form = new MainForm();
            form.CreateControl();
            form.SetAuditLogPath(@"C:\ProgramData\UsbRepair\audit.jsonl");
            form.SetVolumes([TestVolumes.SafeUsbSsd()]);

            // Simulate focusing the Unhide button (longest description text) at default and minimum sizes.
            var unhideButton = FindControlByText<Button>(form, "Unhide Files...");
            Assert.NotNull(unhideButton);

            var descField = typeof(MainForm).GetField("_actionDescriptionLabel", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(descField);
            var descLabel = Assert.IsType<Label>(descField.GetValue(form));
            descLabel.Text = "[Recovery + Preview] Runs Defender pre-scan first, flags suspicious shortcut-virus .lnk clones, skips OS folders (System Volume Information, $RECYCLE.BIN), and previews all changes before applying.";

            foreach (var size in new[] { new System.Drawing.Size(1080, 740), new System.Drawing.Size(920, 640) })
            {
                form.ClientSize = size;
                PerformLayoutRecursive(form);

                AssertControlInsideForm(form, FindControlByText<Button>(form, "Check Updates")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Refresh Drives")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Export Report...")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Clear Log")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Cancel Operation")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Clear Read-Only")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Safe Eject")!, size);
                AssertControlInsideForm(form, FindControlByText<Button>(form, "Wipe Disk...")!, size);
                AssertControlInsideForm(form, FindControlByText<Label>(form, "Darius Q. Cumpio")!, size);
                AssertControlInsideForm(form, FindControlByText<LinkLabel>(form, "Audit log:")!, size);
                AssertControlInsideForm(form, descLabel, size);
            }
        });
    }

    private static void PerformLayoutRecursive(Control control)
    {
        control.PerformLayout();
        foreach (Control child in control.Controls)
        {
            PerformLayoutRecursive(child);
        }
        control.PerformLayout();
    }

    private static void AssertControlInsideForm(Form form, Control control, System.Drawing.Size clientSize)
    {
        var bounds = GetBoundsRelativeToForm(form, control);
        Assert.True(
            bounds.Right <= clientSize.Width,
            $"Control '{control.Text}' overflows form width: Right={bounds.Right}, ClientWidth={clientSize.Width}");
        Assert.True(
            bounds.Left >= 0,
            $"Control '{control.Text}' has negative Left={bounds.Left}");
        Assert.True(
            bounds.Bottom <= clientSize.Height,
            $"Control '{control.Text}' overflows form height: Bottom={bounds.Bottom}, ClientHeight={clientSize.Height}");
    }

    private static System.Drawing.Rectangle GetBoundsRelativeToForm(Form form, Control control)
    {
        var x = control.Left;
        var y = control.Top;
        var parent = control.Parent;
        while (parent is not null && !ReferenceEquals(parent, form))
        {
            x += parent.Left;
            y += parent.Top;
            parent = parent.Parent;
        }

        return new System.Drawing.Rectangle(x, y, control.Width, control.Height);
    }

    private static T? FindControlByText<T>(Control root, string textSubstring) where T : Control
    {
        foreach (Control child in root.Controls)
        {
            if (child is T typed && typed.Text.Contains(textSubstring, StringComparison.OrdinalIgnoreCase))
            {
                return typed;
            }

            var nested = FindControlByText<T>(child, textSubstring);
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
