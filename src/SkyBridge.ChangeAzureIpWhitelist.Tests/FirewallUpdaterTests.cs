namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

public class FirewallUpdaterTests
{
    private static readonly WhitelistEntry[] List = [new("1.1.1.1", "Home"), new("2.2.2.2", "Office: 1/2")];

    private readonly FakeAzureFirewalls _azure = new();
    private readonly List<string> _progress = [];

    private sealed class Collector(List<string> messages) : IProgress<string>
    {
        public void Report(string value)
        {
            lock (messages)
                messages.Add(value);
        }
    }

    private FirewallUpdater Updater(AppSettings? settings = null) =>
        new(settings ?? FakeAzureFirewalls.Settings, _azure, new Collector(_progress), TimeSpan.Zero);

    [Fact]
    public async Task Every_firewall_ends_up_equal_to_the_whitelist()
    {
        Assert.Empty(await Updater().ApplyAsync(List, startSwitchedOff: false));

        string[] wanted = ["1.1.1.1/32", "2.2.2.2/32"];
        Assert.Equal(wanted, _azure.Network["nsg-prod"][0].Sources);
        Assert.Equal(wanted, _azure.Network["nsg-prod"][1].Sources);
        Assert.Equal(wanted, _azure.Network["nsg-test"][0].Sources);
        Assert.Equal(
            [
                new("Home (1.1.1.1)", "1.1.1.1", "1.1.1.1"),
                new("Office- 1-2 (2.2.2.2)", "2.2.2.2", "2.2.2.2")
            ],
            _azure.Sql);
        Assert.Contains("vm-prod script", _azure.Changes);
        Assert.Contains("vm-test script", _azure.Changes);
    }

    [Fact]
    public async Task Rules_open_to_everyone_and_outgoing_rules_are_not_touched()
    {
        await Updater().ApplyAsync(List, startSwitchedOff: false);

        Assert.Equal(["*"], _azure.Network["nsg-prod"][2].Sources);
        Assert.Equal(["*"], _azure.Network["nsg-test"][1].Sources);
    }

    /// <summary>Otherwise an address that stays would be shut out for a moment.</summary>
    [Fact]
    public async Task Database_rules_are_added_before_old_ones_are_deleted()
    {
        await Updater().ApplyAsync(List, startSwitchedOff: false);

        var sql = _azure.Changes.Where(change => change.StartsWith("sql")).ToArray();
        Assert.Equal(["sql set Home (1.1.1.1)", "sql set Office- 1-2 (2.2.2.2)", "sql delete AllowAllWindowsAzureIps", "sql delete FrankPC", "sql delete Office"], sql);
    }

    [Fact]
    public async Task Database_rule_named_in_KeepRules_stays_and_is_mentioned()
    {
        var settings = FakeAzureFirewalls.Settings with { SqlServers = [new("Production database", "rg", "sql", ["AllowAllWindowsAzureIps"])] };

        Assert.Contains("every machine inside Azure", Assert.Single((await Updater(settings).PlanAsync(List, default)).Notes));
        Assert.Empty(await Updater(settings).ApplyAsync(List, startSwitchedOff: false));
        Assert.Contains(_azure.Sql, rule => rule.Name == "AllowAllWindowsAzureIps");
    }

    [Fact]
    public async Task Second_update_changes_nothing_in_Azure()
    {
        await Updater().ApplyAsync(List, startSwitchedOff: false);
        _azure.Changes.Clear();

        Assert.Empty((await Updater().PlanAsync(List, default)).Changes);
        Assert.Empty(await Updater().ApplyAsync(List, startSwitchedOff: false));
        Assert.DoesNotContain(_azure.Changes, change => !change.EndsWith("script"));
    }

    [Fact]
    public async Task Plan_shows_what_changes_and_changes_nothing()
    {
        _azure.Power["vm-test"] = "deallocated";
        _azure.Network["nsg-test"].Add(new("Forgotten", true, ["7.7.7.7/32"]));

        var plan = await Updater().PlanAsync(List, default);

        Assert.Empty(_azure.Changes);
        Assert.Equal(["Production server, Rdp", "Production server, Sql", "Test server, Rdp", "Production database"],
            plan.Changes.Select(change => change.Firewall));
        Assert.Equal(["2.2.2.2"], plan.Changes[2].Added);
        Assert.Equal(["9.9.9.9"], plan.Changes[2].Removed);
        Assert.Equal(["every machine inside Azure (0.0.0.0)", "5.5.5.0-5.5.5.9"], plan.Changes[3].Removed);
        Assert.Equal("vm-test", Assert.Single(plan.SwitchedOff).Name);
        Assert.Contains("Forgotten also lets in 7.7.7.7", Assert.Single(plan.Notes));
    }

    [Fact]
    public async Task Failure_of_one_firewall_does_not_stop_the_others()
    {
        _azure.OnChange = change =>
        {
            if (change.StartsWith("nsg-prod Rdp") || change == "vm-prod script")
                throw new InvalidOperationException("refused");
        };

        var problems = await Updater().ApplyAsync(List, startSwitchedOff: false);

        Assert.Equal(["Production server, Rdp: refused", "Production server, Windows Firewall: refused"], problems);
        Assert.Equal(2, _azure.Network["nsg-prod"][1].Sources.Count);
        Assert.Contains("vm-test script", _azure.Changes);
        Assert.Equal(2, _azure.Sql.Count);
    }

    [Theory]
    [InlineData("Missing", "has no rule Missing")]
    [InlineData("Outbound", "does not let anyone in")]
    public async Task Wrong_rule_in_the_settings_is_an_error(string rule, string expected)
    {
        var settings = FakeAzureFirewalls.Settings with { NetworkSecurityGroups = [new("Test server", "rg", "nsg-test", [rule])] };

        Assert.Contains(expected, (await Assert.ThrowsAsync<InvalidOperationException>(() => Updater(settings).PlanAsync(List, default))).Message);
        Assert.Contains(expected, (await Updater(settings).ApplyAsync(List, false))[0]);
    }

    [Fact]
    public async Task Empty_whitelist_is_refused()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => Updater().ApplyAsync([], startSwitchedOff: true));
        Assert.Empty(_azure.Changes);
    }

    [Fact]
    public async Task Server_that_is_switched_off_is_started_updated_and_switched_off_again()
    {
        _azure.Power["vm-test"] = "deallocated";
        var failures = 2;
        _azure.OnChange = change =>
        {
            // Not ready for commands right after the start.
            if (change == "vm-test script" && failures-- > 0)
                throw new Azure.RequestFailedException("not ready");
        };

        Assert.Empty(await Updater().ApplyAsync(List, startSwitchedOff: true));

        Assert.Equal(["vm-test start", "vm-test script", "vm-test script", "vm-test script", "vm-test deallocate"],
            _azure.Changes.Where(change => change.StartsWith("vm-test")));
        Assert.DoesNotContain("vm-prod deallocate", _azure.Changes);
    }

    [Fact]
    public async Task Server_is_switched_off_again_when_its_update_fails()
    {
        _azure.Power["vm-test"] = "deallocated";
        _azure.WindowsFirewallAnswer = machine => machine == "vm-test" ? "access denied" : null;

        Assert.Contains("access denied", Assert.Single(await Updater().ApplyAsync(List, startSwitchedOff: true)));
        Assert.Equal("vm-test deallocate", _azure.Changes.Last(change => change.StartsWith("vm-test")));
    }

    [Fact]
    public async Task Server_that_stays_on_by_accident_is_reported()
    {
        _azure.Power["vm-test"] = "deallocated";
        _azure.OnChange = change =>
        {
            if (change == "vm-test deallocate")
                throw new InvalidOperationException("no");
        };

        Assert.Contains("STILL ON", Assert.Single(await Updater().ApplyAsync(List, startSwitchedOff: true)));
    }

    [Theory]
    [InlineData("deallocated", "switched off")]
    [InlineData("starting", "The server is starting")]
    public async Task Server_that_cannot_be_reached_is_reported_and_left_alone(string state, string expected)
    {
        _azure.Power["vm-test"] = state;

        Assert.Contains(expected, Assert.Single(await Updater().ApplyAsync(List, startSwitchedOff: false)));
        Assert.DoesNotContain(_azure.Changes, change => change.StartsWith("vm-test"));
    }

    [Theory]
    [InlineData("RULE|Sql rule|1.1.1.1,2.2.2.2", "\"Mail rule\" was not updated")]
    [InlineData("RULE|Sql rule|1.1.1.1,2.2.2.2\nRULE|Mail rule|1.1.1.1", "\"Mail rule\" still differs")]
    public async Task Windows_firewall_rule_that_was_not_set_is_reported(string answer, string expected)
    {
        _azure.WindowsFirewallAnswer = machine => machine == "vm-test" ? answer : null;

        Assert.Contains(expected, Assert.Single(await Updater().ApplyAsync(List, startSwitchedOff: false)));
    }
}
