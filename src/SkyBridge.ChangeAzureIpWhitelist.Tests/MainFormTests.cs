using System.Reflection;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

/// <summary>Works on the real window, which is never shown.</summary>
public class MainFormTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), $"whitelist-form-tests-{Guid.NewGuid():N}");
    private readonly FakeAzureFirewalls _azure = new();
    private readonly FakeWhitelistStore _store = new();
    private Func<CancellationToken, Task>? _duringSignIn;
    private string _ownAddress = "1.1.1.1";
    private UpdateDecision _decision = new(true, true);
    private (UpdatePlan Plan, string? MissingOwnAddress)? _asked;

    public void Dispose()
    {
        if (Directory.Exists(_folder))
            Directory.Delete(_folder, recursive: true);
    }

    private async Task<AzureSession> SignIn(CancellationToken cancellationToken)
    {
        if (_duringSignIn is not null)
            await _duringSignIn(cancellationToken);
        return new AzureSession("frank", _store, _azure);
    }

    private void WithForm(Func<MainForm, Task> test, bool signIn = true)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
            using var form = new MainForm(
                FakeAzureFirewalls.Settings,
                Path.Combine(_folder, "log.txt"),
                SignIn,
                _ => Task.FromResult(_ownAddress),
                (_, plan, missing) =>
                {
                    _asked = (plan, missing);
                    return _decision;
                });
            form.CreateControl();
            var running = Run();
            while (!running.IsCompleted)
            {
                Application.DoEvents();
                Thread.Sleep(1);
            }

            Application.DoEvents();
            failure = running.Exception?.InnerException;

            async Task Run()
            {
                if (signIn)
                    await form.SignInAsync();
                await test(form);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), "The window did not finish.");
        if (failure is not null)
            throw new Exception(failure.Message, failure);
    }

    /// <summary>PerformClick does nothing in a window that is not shown.</summary>
    private static void Click(Button button) =>
        typeof(Button).GetMethod("OnClick", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(button, [EventArgs.Empty]);

    private static void Fill(WhitelistRow row, string address, string name)
    {
        row.AddressBox.Text = address;
        row.NameBox.Text = name;
    }

    [Fact]
    public void Saving_a_filled_bottom_row_adds_a_new_empty_one()
    {
        WithForm(async form =>
        {
            Assert.True(Assert.Single(form.Rows).IsEmpty);

            Fill(form.Rows[0], " 1.1.1.1 ", " Home ");
            Assert.Single(form.Rows);
            Assert.True(await form.SaveWhitelistAsync());

            Assert.Equal(2, form.Rows.Count);
            Assert.True(form.Rows[1].IsEmpty);
            Assert.True(await form.SaveWhitelistAsync());
            Assert.Equal(2, form.Rows.Count);
        });
        Assert.Equal([new WhitelistEntry("1.1.1.1", "Home")], _store.Saved);

        // The next start shows it, with the empty row below.
        WithForm(async form =>
        {
            await Task.Yield();
            Assert.Equal(["1.1.1.1", ""], form.Rows.Select(row => row.AddressBox.Text));
        });
    }

    [Fact]
    public void Rows_are_shown_in_order_with_the_empty_one_at_the_bottom()
    {
        _store.Saved = [new("1.1.1.1", "A"), new("2.2.2.2", "B"), new("3.3.3.3", "C")];
        WithForm(async form =>
        {
            await Task.Yield();
            form.PerformLayout();
            var tops = form.Rows.Select(row => row.Top).ToArray();
            Assert.Equal(4, tops.Distinct().Count());
            Assert.Equal(tops.Order(), tops);
        });
    }

    /// <summary>Rows added later were not scaled to the screen like the first ones.</summary>
    [Fact]
    public void Rows_line_up_whether_loaded_or_added_later()
    {
        _store.Saved = [new("1.1.1.1", "A")];
        WithForm(async form =>
        {
            Fill(form.Rows[1], "2.2.2.2", "B");
            Assert.True(await form.SaveWhitelistAsync());
            form.PerformLayout();

            Assert.Equal(3, form.Rows.Count);
            foreach (var row in form.Rows)
            {
                Assert.Equal(Bounds(form.Rows[0]), Bounds(row));
                Assert.All(row.Controls.Cast<Control>(), control => Assert.InRange(Middle(control) - Middle(row.DeleteButton), -1, 1));
                // As large as the scaling of the screen asks for.
                Assert.InRange(row.DeleteButton.Height, 23 * form.DeviceDpi / 96, 30 * form.DeviceDpi / 96);
            }

            Assert.Equal((form.SaveButton.Top, form.SaveButton.Height), (form.UpdateButton.Top, form.UpdateButton.Height));
        });

        static Rectangle[] Bounds(WhitelistRow row) => row.Controls.Cast<Control>().Select(control => control.Bounds).ToArray();
        static int Middle(Control control) => control.Top + control.Height / 2;
    }

    [Fact]
    public void List_without_a_name_is_not_saved()
    {
        _store.Saved = [new("1.1.1.1", "Home")];
        WithForm(async form =>
        {
            Fill(form.Rows[1], "2.2.2.2", " ");
            Assert.False(await form.SaveWhitelistAsync());
            Assert.Contains("Give 2.2.2.2 a name", form.Status);
            Assert.Equal(2, form.Rows.Count);
        });
        Assert.Single(_store.Saved);
    }

    [Fact]
    public void Rows_can_be_changed_and_deleted()
    {
        _store.Saved = [new("1.1.1.1", "Home"), new("2.2.2.2", "Office")];
        WithForm(async form =>
        {
            Click(form.Rows[0].DeleteButton);
            Fill(form.Rows[0], "3.3.3.3", "New office");
            Assert.Equal(2, _store.Saved.Count);
            Assert.True(await form.SaveWhitelistAsync());

            // On the empty row it only clears what was typed.
            Fill(form.Rows[1], "4.4.4.4", "Typo");
            Click(form.Rows[1].DeleteButton);
            Assert.True(Assert.Single(form.Rows.Skip(1)).IsEmpty);
        });
        Assert.Equal([new WhitelistEntry("3.3.3.3", "New office")], _store.Saved);
    }

    [Fact]
    public void Own_public_address_is_filled_in()
    {
        _ownAddress = "8.8.4.4";
        WithForm(async form =>
        {
            Fill(form.Rows[0], "1.1.1.1", "Home");
            Click(form.Rows[0].PublicAddressButton);
            await Task.Delay(50);
            Assert.Equal(new WhitelistEntry("8.8.4.4", "Home"), form.Rows[0].Entry);
        });
    }

    [Fact]
    public void Update_saves_the_list_first_and_then_changes_Azure()
    {
        WithForm(async form =>
        {
            Fill(form.Rows[0], "1.1.1.1", "Home");
            await form.UpdateFirewallsAsync();
            Assert.Equal("Done. Every firewall is equal to the whitelist.", form.Status);
            Assert.True(form.UpdateButton.Enabled);
        });
        Assert.Single(_store.Saved);
        Assert.Null(_asked!.Value.MissingOwnAddress);
        Assert.Equal(["1.1.1.1/32"], _azure.Network["nsg-test"][0].Sources);
        Assert.Contains("Signed in to Azure as frank.", File.ReadAllText(Path.Combine(_folder, "log.txt")));
    }

    [Fact]
    public void Nothing_changes_when_the_user_says_no()
    {
        _store.Saved = [new("2.2.2.2", "Office")];
        _decision = new(false, true);
        WithForm(async form =>
        {
            await form.UpdateFirewallsAsync();
            Assert.Contains("The firewalls were not changed", form.Status);
        });
        Assert.Equal("1.1.1.1", _asked!.Value.MissingOwnAddress);
        Assert.Empty(_azure.Changes);
    }

    [Fact]
    public void Nothing_can_be_done_before_the_sign_in()
    {
        WithForm(async form =>
        {
            Assert.Empty(form.Rows);
            Assert.False(form.SaveButton.Enabled);
            Assert.False(form.UpdateButton.Enabled);
            Assert.False(await form.SaveWhitelistAsync());
            await form.UpdateFirewallsAsync();
        }, signIn: false);
        Assert.Empty(_azure.Changes);
    }

    [Fact]
    public void Sign_in_can_be_cancelled_and_done_again()
    {
        _store.Saved = [new("1.1.1.1", "Home")];
        _duringSignIn = token => Task.Delay(Timeout.Infinite, token);
        WithForm(async form =>
        {
            var signIn = form.SignInAsync();
            Click(form.CancelUpdateButton);
            await signIn;
            Assert.Contains("Sign-in cancelled", form.Status);
            Assert.False(form.SaveButton.Enabled);

            _duringSignIn = null;
            await form.SignInAsync();
            Assert.Equal(2, form.Rows.Count);
            Assert.True(form.SaveButton.Enabled);
        }, signIn: false);
    }

    /// <summary>An empty list instead could be saved over the real one.</summary>
    [Fact]
    public void List_that_cannot_be_read_is_not_shown_as_empty()
    {
        _store.OnAccess = () => throw new InvalidOperationException("no access\r\nStatus: 403");
        WithForm(async form =>
        {
            await Task.Yield();
            Assert.Equal("The whitelist cannot be shown. no access", form.Status);
            Assert.Contains("Status: 403", form.Messages);
            Assert.Empty(form.Rows);
            Assert.False(form.SaveButton.Enabled);
        });
    }

    [Fact]
    public void List_changed_on_another_pc_is_shown_and_not_sent_to_the_firewalls()
    {
        _store.Saved = [new("1.1.1.1", "Home")];
        WithForm(async form =>
        {
            Fill(form.Rows[1], "2.2.2.2", "Mine");
            _store.OnAccess = () => throw new WhitelistChangedElsewhereException([new("3.3.3.3", "Theirs")]);

            await form.UpdateFirewallsAsync();

            Assert.Contains("changed on another PC", form.Status);
            Assert.Equal(["3.3.3.3", ""], form.Rows.Select(row => row.AddressBox.Text));
            Assert.Contains("Not saved: 2.2.2.2 Mine", form.Messages);
            Assert.True(form.SaveButton.Enabled);
        });
        Assert.Null(_asked);
        Assert.Empty(_azure.Changes);
    }

    [Fact]
    public void Failed_save_keeps_what_was_typed_and_does_not_touch_the_firewalls()
    {
        WithForm(async form =>
        {
            Fill(form.Rows[0], "1.1.1.1", "Home");
            _store.OnAccess = () => throw new InvalidOperationException("no network");

            await form.UpdateFirewallsAsync();

            Assert.Equal("Not saved. no network", form.Status);
            Assert.Equal(new WhitelistEntry("1.1.1.1", "Home"), Assert.Single(form.Rows).Entry);
        });
        Assert.Empty(_azure.Changes);
    }

    [Fact]
    public void Update_can_be_cancelled_while_the_firewalls_are_read()
    {
        _store.Saved = [new("1.1.1.1", "Home")];
        _azure.OnRead = token => Task.Delay(Timeout.Infinite, token);
        WithForm(async form =>
        {
            var update = form.UpdateFirewallsAsync();
            Assert.False(form.SaveButton.Enabled);
            Click(form.CancelUpdateButton);
            await update;
            Assert.Contains("Cancelled", form.Status);
            Assert.True(form.SaveButton.Enabled);
        });
        Assert.Null(_asked);
    }

    [Fact]
    public void Failed_update_is_shown_and_logged()
    {
        _store.Saved = [new("1.1.1.1", "Home")];
        _azure.OnChange = change => { if (change.StartsWith("sql")) throw new InvalidOperationException("database refused"); };
        WithForm(async form =>
        {
            await form.UpdateFirewallsAsync();
            Assert.Contains("1 of the firewalls could not be updated: Production database: database refused", form.Status);
        });
        Assert.Contains("database refused", File.ReadAllText(Path.Combine(_folder, "log.txt")));
    }

    [Fact]
    public void Empty_list_is_never_sent_to_Azure()
    {
        WithForm(async form =>
        {
            await form.UpdateFirewallsAsync();
            Assert.Contains("lock everyone out", form.Status);
        });
        Assert.Null(_asked);
        Assert.Empty(_azure.Changes);
    }
}
