namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <summary>Sets Windows Firewall rules inside a virtual machine and reports what they are afterwards.</summary>
internal static class WindowsFirewallScript
{
    private const string Rule = "RULE|";
    private const string Other = "OTHER|";

    public sealed record Result(
        IReadOnlyList<(string Name, IReadOnlyList<string> Addresses)> Rules,
        IReadOnlyList<string> OtherRules);

    public static string Create(IEnumerable<string> ruleNames, IEnumerable<string> addresses)
    {
        static string List(IEnumerable<string> values) =>
            $"@({string.Join(", ", values.Select(value => $"'{value.Replace("'", "''")}'"))})";

        return $$"""
            $ErrorActionPreference = 'Stop'
            $names = {{List(ruleNames)}}
            $addresses = {{List(addresses)}}
            foreach ($name in $names) {
                foreach ($rule in @(Get-NetFirewallRule -DisplayName $name)) {
                    Set-NetFirewallRule -Name $rule.Name -RemoteAddress $addresses
                    $now = @((Get-NetFirewallRule -Name $rule.Name | Get-NetFirewallAddressFilter).RemoteAddress)
                    "{{Rule}}$name|$($now -join ',')"
                }
            }
            foreach ($rule in @(Get-NetFirewallRule -DisplayName 'SkyBridge*')) {
                if ($names -contains $rule.DisplayName -or "$($rule.Direction) $($rule.Action) $($rule.Enabled)" -ne 'Inbound Allow True') { continue }
                if (@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) -match '^\d+\.') { "{{Other}}$($rule.DisplayName)" }
            }
            """;
    }

    public static Result Read(string output)
    {
        var lines = output.Split('\n').Select(line => line.Trim()).ToArray();
        var rules = new List<(string, IReadOnlyList<string>)>();
        foreach (var line in lines.Where(line => line.StartsWith(Rule)))
        {
            var separator = line.LastIndexOf('|');
            if (separator >= Rule.Length)
                rules.Add((line[Rule.Length..separator], line[(separator + 1)..].Split(',')));
        }

        return new Result(
            rules,
            lines.Where(line => line.StartsWith(Other)).Select(line => line[Other.Length..]).Distinct().ToArray());
    }
}
