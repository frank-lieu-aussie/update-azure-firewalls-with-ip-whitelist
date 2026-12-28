using System.Net;
using System.Net.Sockets;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <summary>What will change on one firewall rule, or on the database as a whole.</summary>
public sealed record FirewallChange(string Firewall, IReadOnlyList<string> Added, IReadOnlyList<string> Removed);

/// <param name="SwitchedOff">Machines whose Windows Firewall cannot be reached unless they are started.</param>
/// <param name="Notes">Rules that also let addresses in and are left as they are.</param>
public sealed record UpdatePlan(
    IReadOnlyList<FirewallChange> Changes,
    IReadOnlyList<VirtualMachineSettings> SwitchedOff,
    IReadOnlyList<string> Notes);

/// <summary>Makes every firewall in the settings let in the whitelist and nobody else.</summary>
public sealed class FirewallUpdater(
    AppSettings settings,
    IAzureFirewalls azure,
    IProgress<string> progress,
    TimeSpan retryDelay)
{
    private const string Running = "running";
    private const string Deallocated = "deallocated";
    private const int AttemptsAfterStart = 4;

    /// <summary>Reads the firewalls and changes nothing.</summary>
    public async Task<UpdatePlan> PlanAsync(IReadOnlyList<WhitelistEntry> whitelist, CancellationToken cancellationToken)
    {
        var wanted = whitelist.Select(entry => entry.Address).ToArray();
        var changes = new List<FirewallChange>();
        var notes = new List<string>();
        var switchedOff = new List<VirtualMachineSettings>();

        foreach (var group in settings.NetworkSecurityGroups)
        {
            var rules = await azure.GetNetworkRulesAsync(group, cancellationToken);
            foreach (var name in group.Rules)
                AddChange($"{group.DisplayName}, {name}", FindRule(group, rules, name).Sources.Select(Plain));

            notes.AddRange(rules
                .Where(rule => rule.LetsIn && !Contains(group.Rules, rule.Name) &&
                               rule.Sources.Count > 0 && rule.Sources.All(IsAddressOrNetwork))
                .Select(rule => $"{group.DisplayName}: rule {rule.Name} also lets in {string.Join(", ", rule.Sources.Select(Plain))}. " +
                                "It is not in appsettings.json, so it is not changed."));
        }

        foreach (var server in settings.SqlServers)
        {
            var rules = await azure.GetSqlRulesAsync(server, cancellationToken);
            AddChange(server.DisplayName, rules.Where(rule => !Contains(server.KeepRules, rule.Name)).Select(Range));
            notes.AddRange(rules
                .Where(rule => Contains(server.KeepRules, rule.Name))
                .Select(rule => $"{server.DisplayName}: rule {rule.Name} is kept. It lets in {Range(rule)}."));
        }

        foreach (var machine in settings.VirtualMachines)
        {
            if (await azure.GetPowerStateAsync(machine, cancellationToken) == Deallocated)
                switchedOff.Add(machine);
        }

        return new UpdatePlan(changes, switchedOff, notes);

        void AddChange(string firewall, IEnumerable<string> current)
        {
            var now = current.Distinct().ToArray();
            var added = wanted.Except(now).ToArray();
            var removed = now.Except(wanted).ToArray();
            if (added.Length > 0 || removed.Length > 0)
                changes.Add(new FirewallChange(firewall, added, removed));
        }
    }

    /// <summary>
    /// Updates every firewall and checks each one afterwards. One that fails does not
    /// stop the others.
    /// </summary>
    /// <param name="startSwitchedOff">
    /// Start machines that are switched off to update their Windows Firewall, and switch them off again.
    /// </param>
    /// <returns>What is not equal to the whitelist; empty when everything is.</returns>
    public async Task<IReadOnlyList<string>> ApplyAsync(IReadOnlyList<WhitelistEntry> whitelist, bool startSwitchedOff)
    {
        if (whitelist.Count == 0)
            throw new InvalidOperationException("An empty whitelist would lock everyone out.");

        var problems = new List<string>();
        var wanted = whitelist.Select(entry => entry.Address).ToArray();

        foreach (var group in settings.NetworkSecurityGroups)
        {
            // One rule at a time: Azure refuses two changes to one group at once.
            foreach (var name in group.Rules)
                await Try($"{group.DisplayName}, {name}", () => UpdateNetworkRuleAsync(group, name, wanted));
        }

        foreach (var server in settings.SqlServers)
            await Try(server.DisplayName, () => UpdateSqlServerAsync(server, whitelist));

        await Task.WhenAll(settings.VirtualMachines.Select(machine => Try(
            $"{machine.DisplayName}, Windows Firewall",
            () => UpdateWindowsFirewallAsync(machine, wanted, startSwitchedOff))));
        return problems;

        async Task Try(string firewall, Func<Task> update)
        {
            try
            {
                await update();
                progress.Report($"{firewall}: equal to the whitelist.");
            }
            catch (Exception exception)
            {
                lock (problems)
                    problems.Add($"{firewall}: {exception.Message}");
                progress.Report($"{firewall}: NOT UPDATED. {exception.Message}");
            }
        }
    }

    private async Task UpdateNetworkRuleAsync(NetworkSecurityGroupSettings group, string name, string[] wanted)
    {
        if (await IsEqual())
            return;
        await azure.SetNetworkRuleSourcesAsync(group, name, wanted);
        if (!await IsEqual())
            throw new InvalidOperationException("Azure accepted the change, but the rule still differs from the whitelist.");

        async Task<bool> IsEqual() => SameAddresses(
            FindRule(group, await azure.GetNetworkRulesAsync(group, CancellationToken.None), name).Sources, wanted);
    }

    private async Task UpdateSqlServerAsync(SqlServerSettings server, IReadOnlyList<WhitelistEntry> whitelist)
    {
        var wanted = whitelist.ToDictionary(SqlRuleName, entry => entry.Address, StringComparer.OrdinalIgnoreCase);
        var current = await Read();

        // New ones first, so an address that stays is never shut out in between.
        foreach (var (name, address) in wanted)
        {
            if (!current.Any(rule => IsWanted(rule) && string.Equals(rule.Name, name, StringComparison.OrdinalIgnoreCase)))
                await azure.SetSqlRuleAsync(server, name, address);
        }

        foreach (var rule in current.Where(rule => !wanted.ContainsKey(rule.Name)))
            await azure.DeleteSqlRuleAsync(server, rule.Name);

        var updated = await Read();
        if (updated.Count != wanted.Count || !updated.All(IsWanted))
            throw new InvalidOperationException("Azure accepted the changes, but the rules still differ from the whitelist.");

        async Task<IReadOnlyList<SqlRule>> Read() =>
            (await azure.GetSqlRulesAsync(server, CancellationToken.None))
            .Where(rule => !Contains(server.KeepRules, rule.Name)).ToArray();

        bool IsWanted(SqlRule rule) =>
            wanted.TryGetValue(rule.Name, out var address) && rule.Start == address && rule.End == address;
    }

    private async Task UpdateWindowsFirewallAsync(VirtualMachineSettings machine, string[] wanted, bool startSwitchedOff)
    {
        var state = await azure.GetPowerStateAsync(machine, CancellationToken.None);
        if (state == Deallocated)
        {
            if (!startSwitchedOff)
                throw new InvalidOperationException("The server is switched off. Update again once it is running.");

            progress.Report($"{machine.DisplayName}: starting it to update its Windows Firewall.");
            try
            {
                await azure.StartAsync(machine);
                await SetWindowsFirewallAsync(machine, wanted, AttemptsAfterStart);
            }
            finally
            {
                progress.Report($"{machine.DisplayName}: switching it off again.");
                await SwitchOffAsync(machine);
            }
        }
        else if (state == Running)
        {
            progress.Report($"{machine.DisplayName}: updating its Windows Firewall (about a minute).");
            await SetWindowsFirewallAsync(machine, wanted, attempts: 1);
        }
        else
        {
            throw new InvalidOperationException($"The server is {state}. Update again once it is running.");
        }
    }

    private async Task SwitchOffAsync(VirtualMachineSettings machine)
    {
        try
        {
            await azure.DeallocateAsync(machine);
        }
        catch (Exception exception)
        {
            throw new InvalidOperationException(
                $"THE SERVER IS STILL ON and costs money, because switching it off failed: {exception.Message}", exception);
        }
    }

    private async Task SetWindowsFirewallAsync(VirtualMachineSettings machine, string[] wanted, int attempts)
    {
        string output;
        while (true)
        {
            try
            {
                output = await azure.RunAsync(machine, WindowsFirewallScript.Create(machine.WindowsFirewallRules, wanted));
                break;
            }
            // A machine that has just started may not take commands yet.
            catch (Azure.RequestFailedException) when (--attempts > 0)
            {
                await Task.Delay(retryDelay);
            }
        }

        var result = WindowsFirewallScript.Read(output);
        foreach (var other in result.OtherRules)
            progress.Report($"{machine.DisplayName}: Windows Firewall rule \"{other}\" also limits addresses. " +
                            "It is not in appsettings.json, so it is not changed.");
        foreach (var name in machine.WindowsFirewallRules)
        {
            var rules = result.Rules.Where(rule => rule.Name == name).ToArray();
            if (rules.Length == 0)
                throw new InvalidOperationException($"Rule \"{name}\" was not updated. The server answered: {output.Trim()}");
            if (!rules.All(rule => SameAddresses(rule.Addresses, wanted)))
                throw new InvalidOperationException($"Rule \"{name}\" still differs from the whitelist.");
        }
    }

    private static NetworkRule FindRule(NetworkSecurityGroupSettings group, IReadOnlyList<NetworkRule> rules, string name)
    {
        var rule = rules.FirstOrDefault(rule => string.Equals(rule.Name, name, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"{group.Name} has no rule {name}. Correct appsettings.json.");
        return rule.LetsIn
            ? rule
            : throw new InvalidOperationException($"Rule {name} of {group.Name} does not let anyone in, so the whitelist does not belong there.");
    }

    /// <summary>The name of the entry with what Azure does not allow in it replaced; the address keeps it unique.</summary>
    internal static string SqlRuleName(WhitelistEntry entry)
    {
        var name = string.Concat(entry.Name.Select(c => char.IsControl(c) || "<>*%&:\\/?#".Contains(c) ? '-' : c));
        return $"{name} ({entry.Address})";
    }

    private static bool SameAddresses(IEnumerable<string> current, IEnumerable<string> wanted) =>
        current.Select(Plain).ToHashSet().SetEquals(wanted);

    private static string Plain(string source)
    {
        foreach (var suffix in new[] { "/32", "/255.255.255.255" })
        {
            if (source.EndsWith(suffix))
                return source[..^suffix.Length];
        }

        return source;
    }

    private static string Range(SqlRule rule) => rule switch
    {
        // What Azure means by this address in a database rule.
        { Start: "0.0.0.0", End: "0.0.0.0" } => "every machine inside Azure (0.0.0.0)",
        _ when rule.Start == rule.End => rule.Start,
        _ => $"{rule.Start}-{rule.End}"
    };

    private static bool IsAddressOrNetwork(string source) =>
        !source.StartsWith("0.0.0.0") &&
        IPAddress.TryParse(source.Split('/')[0], out var address) && address.AddressFamily == AddressFamily.InterNetwork;

    private static bool Contains(string[] names, string name) => names.Contains(name, StringComparer.OrdinalIgnoreCase);
}
