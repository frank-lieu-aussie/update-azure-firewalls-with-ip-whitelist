using Azure.Core;
using Azure.Identity;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <summary>What a signed-in user can work with.</summary>
public sealed record AzureSession(string User, IWhitelistStore Whitelist, IAzureFirewalls Firewalls)
{
    /// <summary>
    /// Opens the Microsoft sign-in page in the default browser. The sign-in is only
    /// remembered until the app is closed.
    /// </summary>
    public static async Task<AzureSession> SignInWithBrowserAsync(AppSettings settings, CancellationToken cancellationToken)
    {
        var credential = new InteractiveBrowserCredential(new InteractiveBrowserCredentialOptions
        {
            TenantId = settings.AzureTenantId
        });
        try
        {
            var account = await credential.AuthenticateAsync(
                new TokenRequestContext(["https://management.azure.com/.default"]), cancellationToken);
            return new AzureSession(
                account.Username,
                new AzureWhitelistStore(settings.WhitelistFile, credential),
                new AzureFirewalls(settings.AzureSubscriptionId, credential));
        }
        catch (AuthenticationFailedException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
    }
}
