using System.Net;
using System.Net.Sockets;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

public static class PublicAddress
{
    /// <summary>Asks a public service which address this computer connects from.</summary>
    public static async Task<string> LookUpAsync(CancellationToken cancellationToken)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        Exception? failure = null;
        foreach (var service in new[] { "https://api.ipify.org", "https://checkip.amazonaws.com" })
        {
            try
            {
                var text = (await client.GetStringAsync(service, cancellationToken)).Trim();
                if (IPAddress.TryParse(text, out var address) && address.AddressFamily == AddressFamily.InterNetwork)
                    return address.ToString();
            }
            catch (Exception exception) when (
                !cancellationToken.IsCancellationRequested &&
                exception is HttpRequestException or OperationCanceledException)
            {
                failure = exception;
            }
        }

        throw new InvalidOperationException("Could not find out this computer's public IP address.", failure);
    }
}
