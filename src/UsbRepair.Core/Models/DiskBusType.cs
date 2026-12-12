namespace UsbRepair.Core.Models;

/// <summary>
/// Storage bus types matching <c>MSFT_Disk.BusType</c> in <c>root\Microsoft\Windows\Storage</c>.
/// </summary>
public enum DiskBusType : ushort
{
    Unknown = 0,
    Scsi = 1,
    Atapi = 2,
    Ata = 3,
    Ieee1394 = 4,
    Ssa = 5,
    FibreChannel = 6,
    Usb = 7,
    Raid = 8,
    IScsi = 9,
    Sas = 10,
    Sata = 11,
    Sd = 12,
    Mmc = 13,
    Virtual = 14,
    FileBackedVirtual = 15,
    Spaces = 16,
    Nvme = 17,
    Scm = 18,
    Ufs = 19,
}

public static class DiskBusTypeExtensions
{
    public static string ToDisplayName(this DiskBusType busType) => busType switch
    {
        DiskBusType.Usb => "USB",
        DiskBusType.Nvme => "NVMe",
        DiskBusType.Sata => "SATA",
        DiskBusType.Scsi => "SCSI",
        DiskBusType.Sas => "SAS",
        DiskBusType.Raid => "RAID",
        DiskBusType.IScsi => "iSCSI",
        DiskBusType.Sd => "SD",
        DiskBusType.Mmc => "MMC",
        DiskBusType.Virtual => "Virtual",
        DiskBusType.FileBackedVirtual => "File-Backed Virtual (VHDX)",
        DiskBusType.Spaces => "Storage Spaces",
        DiskBusType.FibreChannel => "Fibre Channel",
        DiskBusType.Ieee1394 => "IEEE 1394",
        DiskBusType.Ata => "ATA",
        DiskBusType.Atapi => "ATAPI",
        DiskBusType.Ssa => "SSA",
        DiskBusType.Scm => "SCM",
        DiskBusType.Ufs => "UFS",
        _ => $"Unknown ({(ushort)busType})",
    };
}
