using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;

namespace UsbRepair.Core.Services;

/// <summary>
/// Verifies Windows Authenticode digital signatures via <c>wintrust.dll!WinVerifyTrust</c>.
/// Distinguishes valid trusted signatures, unsigned files, and tampered/untrusted signatures.
/// </summary>
public sealed class Win32AuthenticodeVerifier : IAuthenticodeVerifier
{
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;

    private const uint TrustENoSignature = 0x800B0100;
    private const uint TrustESubjectFormUnknown = 0x800B0003;
    private const uint TrustEProviderUnknown = 0x800B0001;

    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public AuthenticodeCheckResult VerifyFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return new AuthenticodeCheckResult(
                AuthenticodeStatus.InvalidOrUntrusted,
                $"File not found for Authenticode verification: '{filePath}'.");
        }

        var fullPath = Path.GetFullPath(filePath);
        var fileInfoPtr = IntPtr.Zero;

        try
        {
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = fullPath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero,
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);

            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeNone,
                dwUnionChoice = WtdChoiceFile,
                pFile = fileInfoPtr,
                dwStateAction = WtdStateActionVerify,
            };

            var action = ActionGenericVerifyV2;
            var status = unchecked((uint)WinVerifyTrust(IntPtr.Zero, ref action, ref data));

            // Always close the WinTrust state handle cleanly.
            data.dwStateAction = WtdStateActionClose;
            _ = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            if (status == 0)
            {
                var subject = TryReadSignerSubject(fullPath);
                return new AuthenticodeCheckResult(
                    AuthenticodeStatus.ValidSignature,
                    string.IsNullOrWhiteSpace(subject)
                        ? "Valid Authenticode signature verified."
                        : $"Valid Authenticode signature verified (Signer: {subject}).",
                    subject);
            }

            if (status is TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown)
            {
                return new AuthenticodeCheckResult(
                    AuthenticodeStatus.NotSigned,
                    "File is not Authenticode-signed (integrity validated via SHA256SUMS.txt).");
            }

            return new AuthenticodeCheckResult(
                AuthenticodeStatus.InvalidOrUntrusted,
                $"Authenticode signature verification failed (WinVerifyTrust 0x{status:X8}).");
        }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero)
            {
                Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
                Marshal.FreeCoTaskMem(fileInfoPtr);
            }
        }
    }

    private static string? TryReadSignerSubject(string filePath)
    {
        try
        {
            // X509CertificateLoader handles signed PE/MSI certificates cleanly where supported.
            using var cert = X509CertificateLoader.LoadCertificateFromFile(filePath);
            return cert.Subject;
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException)
        {
            return null;
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        ref Guid pgActionID,
        ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
