using Azure;
using Azure.Core;
using Azure.ResourceManager;
using Azure.ResourceManager.Compute;
using Azure.ResourceManager.Compute.Models;
using Azure.ResourceManager.Network;
using Azure.ResourceManager.Network.Models;
using Azure.ResourceManager.Sql;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <param name="LetsIn">False for rules that block, and for rules about outgoing traffic.</param>
public sealed record NetworkRule(string Name, bool LetsIn, IReadOnlyList<string> Sources);

public sealed record SqlRule(string Name, string Start, string End);

/// <summary>The firewalls in Azure, as one signed-in user.</summary>
public interface IAzureFirewalls
{
    Task<IReadOnlyList<NetworkRule>> GetNetworkRulesAsync(NetworkSecurityGroupSettings group, CancellationToken cancellationToken);
    Task SetNetworkRuleSourcesAsync(NetworkSecurityGroupSettings group, string rule, IReadOnlyList<string> addresses);

    Task<IReadOnlyList<SqlRule>> GetSqlRulesAsync(SqlServerSettings server, CancellationToken cancellationToken);
    Task SetSqlRuleAsync(SqlServerSettings server, string rule, string address);
    Task DeleteSqlRuleAsync(SqlServerSettings server, string rule);

    /// <summary>In Azure's words, such as "running" or "deallocated".</summary>
    Task<string> GetPowerStateAsync(VirtualMachineSettings machine, CancellationToken cancellationToken);
    Task StartAsync(VirtualMachineSettings machine);
    Task DeallocateAsync(VirtualMachineSettings machine);

    /// <summary>Runs PowerShell on the machine and returns what it wrote.</summary>
    Task<string> RunAsync(VirtualMachineSettings machine, string script);
}

public sealed class AzureFirewalls(string subscriptionId, TokenCredential credential) : IAzureFirewalls
{
    private readonly ArmClient _client = new(credential);

    public async Task<IReadOnlyList<NetworkRule>> GetNetworkRulesAsync(
        NetworkSecurityGroupSettings group,
        CancellationToken cancellationToken)
    {
        var resource = _client.GetNetworkSecurityGroupResource(NetworkSecurityGroupResource.CreateResourceIdentifier(
            subscriptionId, group.ResourceGroup, group.Name));
        var rules = new List<NetworkRule>();
        await foreach (var rule in resource.GetSecurityRules().GetAllAsync(cancellationToken))
        {
            var data = rule.Data;
            rules.Add(new NetworkRule(
                data.Name,
                data.Direction == SecurityRuleDirection.Inbound && data.Access == SecurityRuleAccess.Allow,
                data.SourceAddressPrefixes.Count > 0
                    ? data.SourceAddressPrefixes.ToArray()
                    : string.IsNullOrEmpty(data.SourceAddressPrefix) ? [] : [data.SourceAddressPrefix]));
        }

        return rules;
    }

    public async Task SetNetworkRuleSourcesAsync(
        NetworkSecurityGroupSettings group,
        string rule,
        IReadOnlyList<string> addresses)
    {
        // Read again so everything else about the rule is written back as it is now.
        var resource = (await _client.GetSecurityRuleResource(SecurityRuleResource.CreateResourceIdentifier(
            subscriptionId, group.ResourceGroup, group.Name, rule)).GetAsync()).Value;
        var data = resource.Data;
        data.SourceAddressPrefix = null;
        data.SourceAddressPrefixes.Clear();
        foreach (var address in addresses)
            data.SourceAddressPrefixes.Add($"{address}/32");
        await resource.UpdateAsync(WaitUntil.Completed, data);
    }

    public async Task<IReadOnlyList<SqlRule>> GetSqlRulesAsync(SqlServerSettings server, CancellationToken cancellationToken)
    {
        var rules = new List<SqlRule>();
        await foreach (var rule in SqlRules(server).GetAllAsync(cancellationToken))
            rules.Add(new SqlRule(rule.Data.Name, rule.Data.StartIPAddress, rule.Data.EndIPAddress));
        return rules;
    }

    public Task SetSqlRuleAsync(SqlServerSettings server, string rule, string address) =>
        SqlRules(server).CreateOrUpdateAsync(
            WaitUntil.Completed,
            rule,
            new SqlFirewallRuleData { StartIPAddress = address, EndIPAddress = address });

    public async Task DeleteSqlRuleAsync(SqlServerSettings server, string rule) =>
        await (await SqlRules(server).GetAsync(rule)).Value.DeleteAsync(WaitUntil.Completed);

    public async Task<string> GetPowerStateAsync(VirtualMachineSettings machine, CancellationToken cancellationToken)
    {
        const string prefix = "PowerState/";
        var view = (await Machine(machine).InstanceViewAsync(cancellationToken)).Value;
        return view.Statuses.Select(status => status.Code)
            .FirstOrDefault(code => code?.StartsWith(prefix) == true)?[prefix.Length..] ?? "in an unknown state";
    }

    public Task StartAsync(VirtualMachineSettings machine) => Machine(machine).PowerOnAsync(WaitUntil.Completed);

    public Task DeallocateAsync(VirtualMachineSettings machine) => Machine(machine).DeallocateAsync(WaitUntil.Completed);

    public async Task<string> RunAsync(VirtualMachineSettings machine, string script)
    {
        var input = new RunCommandInput("RunPowerShellScript");
        input.Script.Add(script);
        var result = await Machine(machine).RunCommandAsync(WaitUntil.Completed, input);
        // Standard output and standard error arrive as separate entries.
        return string.Join(
            Environment.NewLine,
            result.Value.Value.Select(status => status.Message).Where(message => !string.IsNullOrWhiteSpace(message)));
    }

    private SqlFirewallRuleCollection SqlRules(SqlServerSettings server) =>
        _client.GetSqlServerResource(SqlServerResource.CreateResourceIdentifier(
            subscriptionId, server.ResourceGroup, server.Name)).GetSqlFirewallRules();

    private VirtualMachineResource Machine(VirtualMachineSettings machine) =>
        _client.GetVirtualMachineResource(VirtualMachineResource.CreateResourceIdentifier(
            subscriptionId, machine.ResourceGroup, machine.Name));
}
