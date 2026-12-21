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
    private const uint WtdRevokeWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdRevocationCheckChainExcludeRoot = 0x00000080;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;

    private const uint TrustENoSignature = 0x800B0100;
    private const uint TrustESubjectFormUnknown = 0x800B0003;
    private const uint TrustEProviderUnknown = 0x800B0001;
    private const uint CryptERevocationOffline = 0x80092013;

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
        var (status, subject, thumbprint) = InvokeWinVerifyTrust(fullPath, cacheOnlyRevocation: false);

        // If online CRL/OCSP is unreachable (e.g., offline technician PC), retry with cached revocation data.
        if (status == CryptERevocationOffline)
        {
            (status, subject, thumbprint) = InvokeWinVerifyTrust(fullPath, cacheOnlyRevocation: true);
        }

        if (status == 0)
        {
            return new AuthenticodeCheckResult(
                AuthenticodeStatus.ValidSignature,
                string.IsNullOrWhiteSpace(subject)
                    ? "Valid Authenticode signature verified (revocation checked)."
                    : $"Valid Authenticode signature verified (Signer: {subject}).",
                subject,
                thumbprint);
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

    private static (uint Status, string? Subject, string? Thumbprint) InvokeWinVerifyTrust(
        string fullPath,
        bool cacheOnlyRevocation)
    {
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

            var provFlags = WtdRevocationCheckChainExcludeRoot |
                            (cacheOnlyRevocation ? WtdCacheOnlyUrlRetrieval : 0u);

            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeWholeChain,
                dwUnionChoice = WtdChoiceFile,
                pFile = fileInfoPtr,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = provFlags,
            };

            var action = ActionGenericVerifyV2;
            var status = unchecked((uint)WinVerifyTrust(IntPtr.Zero, ref action, ref data));

            string? subject = null;
            string? thumbprint = null;
            if (status == 0 && data.hWVTStateData != IntPtr.Zero)
            {
                (subject, thumbprint) = TryExtractSignerFromStateData(data.hWVTStateData);
            }

            // Always close the WinTrust state handle cleanly.
            data.dwStateAction = WtdStateActionClose;
            _ = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            return (status, subject, thumbprint);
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

    private static (string? Subject, string? Thumbprint) TryExtractSignerFromStateData(IntPtr stateData)
    {
        try
        {
            var provData = WTHelperProvDataFromStateData(stateData);
            if (provData == IntPtr.Zero)
            {
                return (null, null);
            }

            var signer = WTHelperGetProvSignerFromChain(provData, idxSigner: 0, fCounterSigner: false, idxCounterSigner: 0);
            if (signer == IntPtr.Zero)
            {
                return (null, null);
            }

            var provCertPtr = WTHelperGetProvCertFromChain(signer, idxCert: 0);
            if (provCertPtr == IntPtr.Zero)
            {
                return (null, null);
            }

            var provCert = Marshal.PtrToStructure<CryptProviderCert>(provCertPtr);
            if (provCert.pCert == IntPtr.Zero)
            {
                return (null, null);
            }

            // Copy certificate bytes so we don't take ownership of WinTrust's PCCERT_CONTEXT.
            var certContext = Marshal.PtrToStructure<CertContext>(provCert.pCert);
            if (certContext.pbCertEncoded == IntPtr.Zero || certContext.cbCertEncoded == 0)
            {
                return (null, null);
            }

            var rawBytes = new byte[certContext.cbCertEncoded];
            Marshal.Copy(certContext.pbCertEncoded, rawBytes, 0, rawBytes.Length);
            using var cert = X509CertificateLoader.LoadCertificate(rawBytes);
            return (cert.Subject, cert.Thumbprint);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or EntryPointNotFoundException or AccessViolationException)
        {
            return (null, null);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        ref Guid pgActionID,
        ref WinTrustData pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(
        IntPtr pProvData,
        uint idxSigner,
        [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner,
        uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvCertFromChain(
        IntPtr pSgnr,
        uint idxCert);

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderCert
    {
        public uint cbStruct;
        public IntPtr pCert;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertContext
    {
        public uint dwCertEncodingType;
        public IntPtr pbCertEncoded;
        public uint cbCertEncoded;
    }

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
