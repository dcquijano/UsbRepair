using System.Globalization;
using System.Management;

namespace UsbRepair.Core.Services;

/// <summary>
/// Shared helpers for safely reading typed properties from WMI/CIM <see cref="ManagementBaseObject"/> instances.
/// </summary>
internal static class WmiPropertyReader
{
    public static string GetString(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return string.Empty;
        }

        try
        {
            return obj[property]?.ToString()?.Trim() ?? string.Empty;
        }
        catch (ManagementException)
        {
            return string.Empty;
        }
    }

    public static bool GetBool(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return false;
        }

        try
        {
            return obj[property] is bool b && b;
        }
        catch (ManagementException)
        {
            return false;
        }
    }

    public static ushort GetUInt16(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return 0;
        }

        try
        {
            var val = obj[property];
            return val is null ? (ushort)0 : Convert.ToUInt16(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return 0;
        }
    }

    public static uint GetUInt32(ManagementBaseObject? obj, string property, uint fallback = 0)
    {
        if (obj is null)
        {
            return fallback;
        }

        try
        {
            var val = obj[property];
            return val is null ? fallback : Convert.ToUInt32(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return fallback;
        }
    }

    public static uint? GetNullableUInt32(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return null;
        }

        try
        {
            var val = obj[property];
            return val is null ? null : Convert.ToUInt32(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    public static ulong GetUInt64(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return 0UL;
        }

        try
        {
            var val = obj[property];
            return val is null ? 0UL : Convert.ToUInt64(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return 0UL;
        }
    }

    public static ulong? GetNullableUInt64(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return null;
        }

        try
        {
            var val = obj[property];
            return val is null ? null : Convert.ToUInt64(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    public static char? GetDriveLetter(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return null;
        }

        try
        {
            return ParseDriveLetter(obj[property]);
        }
        catch (ManagementException)
        {
            return null;
        }
    }

    public static char? ParseDriveLetter(object? val)
    {
        if (val is null)
        {
            return null;
        }

        char candidate;
        if (val is char c)
        {
            candidate = c;
        }
        else if (val is ushort u && u <= char.MaxValue)
        {
            candidate = (char)u;
        }
        else
        {
            var str = val.ToString();
            if (string.IsNullOrWhiteSpace(str))
            {
                return null;
            }

            candidate = str.Trim()[0];
        }

        candidate = char.ToUpperInvariant(candidate);
        return candidate is >= 'A' and <= 'Z' ? candidate : null;
    }
}
