namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

/// <summary>The whitelist in memory.</summary>
internal sealed class FakeWhitelistStore : IWhitelistStore
{
    public IReadOnlyList<WhitelistEntry> Saved { get; set; } = [];

    /// <summary>Called before anything is loaded or saved; throws to make it fail.</summary>
    public Action OnAccess { get; set; } = () => { };

    public Task<IReadOnlyList<WhitelistEntry>> LoadAsync(CancellationToken cancellationToken)
    {
        OnAccess();
        return Task.FromResult(Saved);
    }

    public Task SaveAsync(IReadOnlyList<WhitelistEntry> entries)
    {
        OnAccess();
        Saved = entries;
        return Task.CompletedTask;
    }
}
