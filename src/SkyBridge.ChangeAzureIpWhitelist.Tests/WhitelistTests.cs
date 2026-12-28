namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

public class WhitelistTests
{
    [Fact]
    public void Good_list_has_no_problem() =>
        Assert.Null(Whitelist.FindProblem([new("123.243.246.130", "Home"), new("8.8.8.8", "Office <1>")]));

    [Theory]
    [InlineData("8.8.8.8", "", "name")]
    [InlineData("", "Home", "Enter the IP address")]
    [InlineData("", "", "empty")]
    [InlineData("8.8.8", "Home", "not an IP address")]
    [InlineData("010.8.8.8", "Home", "not an IP address")]
    [InlineData("8.8.8.8/24", "Home", "not an IP address")]
    [InlineData("2001:db8::1", "Home", "not an IP address")]
    [InlineData("0.0.0.0", "Home", "not a public address")]
    [InlineData("192.168.1.10", "Home", "not a public address")]
    [InlineData("172.20.0.1", "Home", "not a public address")]
    [InlineData("100.64.0.1", "Home", "not a public address")]
    [InlineData("1.1.1.1", "Other", "twice")]
    [InlineData("8.8.8.8", "FIRST", "used twice")]
    public void Problem_is_found_in_the_right_row(string address, string name, string expected)
    {
        var problem = Whitelist.FindProblem([new("1.1.1.1", "First"), new(address, name)]);

        Assert.Equal(1, problem!.Value.Index);
        Assert.Contains(expected, problem.Value.Problem);
    }

    /// <summary>The settings shipped with the app: every firewall found in Azure on 27 December 2026.</summary>
    [Fact]
    public void Shipped_settings_cover_both_servers_and_the_database()
    {
        var settings = AppSettings.Load(Path.Combine(AppContext.BaseDirectory, "appsettings.json"));

        Assert.Equal(new WhitelistFileSettings("sbsrvdeploy20260804", "ip-whitelist", "whitelist.json"), settings.WhitelistFile);
        Assert.Equal([2, 3], settings.NetworkSecurityGroups.Select(group => group.Rules.Length));
        Assert.Equal("sql-skybridge-prod-eastus", Assert.Single(settings.SqlServers).Name);
        Assert.Equal([1, 3], settings.VirtualMachines.Select(machine => machine.WindowsFirewallRules.Length));
    }
}
