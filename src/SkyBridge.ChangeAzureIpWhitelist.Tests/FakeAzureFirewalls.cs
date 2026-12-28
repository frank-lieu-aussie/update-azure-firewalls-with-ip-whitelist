namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

/// <summary>Azure in memory: two servers and a database, set up like the real ones.</summary>
internal sealed class FakeAzureFirewalls : IAzureFirewalls
{
    public static readonly AppSettings Settings = new(
        "tenant",
        "subscription",
        new("account", "container", "whitelist.json"),
        [
            new("Production server", "rg", "nsg-prod", ["Rdp", "Sql"]),
            new("Test server", "rg", "nsg-test", ["Rdp"])
        ],
        [new("Production database", "rg", "sql", [])],
        [
            new("Production server", "rg", "vm-prod", ["Sql rule"]),
            new("Test server", "rg", "vm-test", ["Sql rule", "Mail rule"])
        ]);

    public Dictionary<string, List<NetworkRule>> Network { get; } = new()
    {
        ["nsg-prod"] = [new("Rdp", true, ["1.1.1.1/32"]), new("Sql", true, ["1.1.1.1/32"]), new("Https", true, ["*"])],
        ["nsg-test"] = [new("Rdp", true, ["1.1.1.1/32", "9.9.9.9/32"]), new("Outbound", false, ["*"])]
    };

    public List<SqlRule> Sql { get; } =
    [
        new("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0"), new("FrankPC", "1.1.1.1", "1.1.1.1"), new("Office", "5.5.5.0", "5.5.5.9")
    ];

    public Dictionary<string, string> Power { get; } = new() { ["vm-prod"] = "running", ["vm-test"] = "running" };

    public Func<CancellationToken, Task> OnRead { get; set; } = _ => Task.CompletedTask;

    /// <summary>Every change made, in order.</summary>
    public List<string> Changes { get; } = [];

    /// <summary>Called with each change before it is made; throws to make it fail.</summary>
    public Action<string> OnChange { get; set; } = _ => { };

    public Func<string, string?> WindowsFirewallAnswer { get; set; } = _ => null;

    public async Task<IReadOnlyList<NetworkRule>> GetNetworkRulesAsync(NetworkSecurityGroupSettings group, CancellationToken cancellationToken)
    {
        await OnRead(cancellationToken);
        return Network[group.Name].ToArray();
    }

    public async Task SetNetworkRuleSourcesAsync(NetworkSecurityGroupSettings group, string rule, IReadOnlyList<string> addresses)
    {
        await Change($"{group.Name} {rule} = {string.Join(",", addresses)}");
        var rules = Network[group.Name];
        var index = rules.FindIndex(existing => existing.Name == rule);
        rules[index] = rules[index] with { Sources = addresses.Select(address => $"{address}/32").ToArray() };
    }

    public Task<IReadOnlyList<SqlRule>> GetSqlRulesAsync(SqlServerSettings server, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<SqlRule>>(Sql.ToArray());

    public async Task SetSqlRuleAsync(SqlServerSettings server, string rule, string address)
    {
        await Change($"sql set {rule}");
        Sql.RemoveAll(existing => existing.Name == rule);
        Sql.Add(new SqlRule(rule, address, address));
    }

    public async Task DeleteSqlRuleAsync(SqlServerSettings server, string rule)
    {
        await Change($"sql delete {rule}");
        Sql.RemoveAll(existing => existing.Name == rule);
    }

    public Task<string> GetPowerStateAsync(VirtualMachineSettings machine, CancellationToken cancellationToken)
    {
        lock (Power)
            return Task.FromResult(Power[machine.Name]);
    }

    public async Task StartAsync(VirtualMachineSettings machine)
    {
        await Change($"{machine.Name} start");
        lock (Power)
            Power[machine.Name] = "running";
    }

    public async Task DeallocateAsync(VirtualMachineSettings machine)
    {
        await Change($"{machine.Name} deallocate");
        lock (Power)
            Power[machine.Name] = "deallocated";
    }

    public async Task<string> RunAsync(VirtualMachineSettings machine, string script)
    {
        await Change($"{machine.Name} script");
        if (WindowsFirewallAnswer(machine.Name) is { } answer)
            return answer;

        var addresses = script.Split('\n').Single(line => line.StartsWith("$addresses"))
            .Split('\'').Where((_, index) => index % 2 == 1);
        return string.Join("\r\n", machine.WindowsFirewallRules.Select(rule => $"RULE|{rule}|{string.Join(",", addresses)}"));
    }

    private Task Change(string change)
    {
        lock (Changes)
            Changes.Add(change);
        OnChange(change);
        return Task.CompletedTask;
    }
}
