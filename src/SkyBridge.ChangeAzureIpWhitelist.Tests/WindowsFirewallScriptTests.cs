using System.Diagnostics;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

/// <summary>
/// Runs the real script with Windows PowerShell, as Azure does, against stand-ins
/// for the firewall commands. The firewall of this computer is not touched.
/// </summary>
public class WindowsFirewallScriptTests
{
    private const string StandIns = """
        $store = @(
            [pscustomobject]@{ Name = 'a'; DisplayName = "SkyBridge Frank's SQL"; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; RemoteAddress = '9.9.9.9' }
            [pscustomobject]@{ Name = 'b'; DisplayName = "SkyBridge Frank's SQL"; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; RemoteAddress = 'Any' }
            [pscustomobject]@{ Name = 'c'; DisplayName = 'SkyBridge Ports'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; RemoteAddress = 'Any' }
            [pscustomobject]@{ Name = 'd'; DisplayName = 'SkyBridge forgotten'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; RemoteAddress = @('7.7.7.7', '6.6.6.6') }
            [pscustomobject]@{ Name = 'e'; DisplayName = 'SkyBridge disabled'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'False'; RemoteAddress = '7.7.7.7' }
        )
        function Get-NetFirewallRule { param($Name, $DisplayName)
            $found = @($store | Where-Object { if ($Name) { $_.Name -eq $Name } else { $_.DisplayName -like $DisplayName } })
            if ($found.Count -eq 0) { Write-Error "No rule $DisplayName" }
            $found }
        function Get-NetFirewallAddressFilter { process { $_ } }
        function Set-NetFirewallRule { param($Name, $RemoteAddress) ($store | Where-Object Name -eq $Name).RemoteAddress = $RemoteAddress }

        """;

    private static async Task<string> Run(string script)
    {
        var path = Path.Combine(Path.GetTempPath(), $"firewall-script-{Guid.NewGuid():N}.ps1");
        await File.WriteAllTextAsync(path, StandIns + script);
        try
        {
            using var process = Process.Start(new ProcessStartInfo("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path])
            {
                RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true
            })!;
            var error = process.StandardError.ReadToEndAsync();
            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            return output + await error;
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Named_rules_are_set_and_others_that_limit_addresses_are_reported()
    {
        var result = WindowsFirewallScript.Read(await Run(WindowsFirewallScript.Create(["SkyBridge Frank's SQL"], ["1.1.1.1", "2.2.2.2"])));

        Assert.Equal(2, result.Rules.Count);
        Assert.All(result.Rules, rule =>
        {
            Assert.Equal("SkyBridge Frank's SQL", rule.Name);
            Assert.Equal(["1.1.1.1", "2.2.2.2"], rule.Addresses);
        });
        Assert.Equal(["SkyBridge forgotten"], result.OtherRules);
    }

    [Fact]
    public async Task Missing_rule_is_not_reported_as_set()
    {
        var output = await Run(WindowsFirewallScript.Create(["SkyBridge gone"], ["1.1.1.1"]));

        Assert.Empty(WindowsFirewallScript.Read(output).Rules);
        Assert.Contains("No rule SkyBridge gone", output);
    }
}
