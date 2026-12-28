using System.Net;
using System.Net.Sockets;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

public sealed record WhitelistEntry(string Address, string Name);

public static class Whitelist
{
    private const int MaxNameLength = 80;

    /// <summary>What is wrong with a list, and with which entry of it; null when it can be saved.</summary>
    public static (int Index, string Problem)? FindProblem(IReadOnlyList<WhitelistEntry> entries)
    {
        for (var i = 0; i < entries.Count; i++)
        {
            var (address, name) = entries[i];
            if (address.Length == 0 && name.Length == 0)
                return (i, $"Row {i + 1} is empty. Fill it in or delete it.");
            if (address.Length == 0)
                return (i, $"Enter the IP address of \"{name}\".");
            if (AddressProblem(address) is { } problem)
                return (i, problem);
            if (name.Length == 0)
                return (i, $"Give {address} a name.");
            if (name.Length > MaxNameLength)
                return (i, $"The name of {address} is longer than {MaxNameLength} characters.");

            for (var earlier = 0; earlier < i; earlier++)
            {
                if (entries[earlier].Address == address)
                    return (i, $"{address} is in the list twice.");
                if (string.Equals(entries[earlier].Name, name, StringComparison.OrdinalIgnoreCase))
                    return (i, $"The name \"{name}\" is used twice.");
            }
        }

        return null;
    }

    private static string? AddressProblem(string text)
    {
        // Writing the address back catches forms such as "1.2" or "010.1.1.1",
        // which Windows would read as a different address.
        if (!IPAddress.TryParse(text, out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork ||
            address.ToString() != text)
            return $"\"{text}\" is not an IP address such as 203.0.113.7.";

        // 0.0.0.0 would even mean "all of Azure" to the production database.
        var b = address.GetAddressBytes();
        var isPublic = !(b[0] is 0 or 10 or 127 or >= 224 ||
                         b[0] == 100 && b[1] is >= 64 and <= 127 ||
                         b[0] == 169 && b[1] == 254 ||
                         b[0] == 172 && b[1] is >= 16 and <= 31 ||
                         b[0] == 192 && b[1] == 168);
        return isPublic ? null : $"{text} is not a public address, so Azure never sees it.";
    }
}
