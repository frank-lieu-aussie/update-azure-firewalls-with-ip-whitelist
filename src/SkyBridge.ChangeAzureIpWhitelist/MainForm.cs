namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

internal sealed class MainForm : Form
{
    public const string Title = "Change Azure IP whitelist";

    private static readonly Color Accent = Color.FromArgb(91, 63, 181);
    private static readonly Color Danger = Color.FromArgb(164, 35, 35);
    private static readonly Color Success = Color.FromArgb(25, 112, 72);

    private readonly AppSettings _settings;
    private readonly string _logPath;
    private readonly Func<CancellationToken, Task<AzureSession>> _signIn;
    private readonly Func<CancellationToken, Task<string>> _lookUpPublicAddress;
    private readonly Func<IWin32Window, UpdatePlan, string?, UpdateDecision> _confirm;

    private readonly Panel _rowsPanel = new() { Dock = DockStyle.Fill, AutoScroll = true };
    private readonly Label _status = new() { AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(3, 8, 3, 8) };
    private readonly TextBox _messages = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.White, TabStop = false
    };

    private readonly List<WhitelistRow> _rows = [];
    private IReadOnlyList<WhitelistEntry> _saved = [];

    /// <summary>Null until the user has signed in and the whitelist is shown.</summary>
    private AzureSession? _session;
    private CancellationTokenSource? _cancellation;
    private bool _busy;

    public MainForm(
        AppSettings settings,
        string logPath,
        Func<CancellationToken, Task<AzureSession>> signIn,
        Func<CancellationToken, Task<string>> lookUpPublicAddress,
        Func<IWin32Window, UpdatePlan, string?, UpdateDecision> confirm)
    {
        _settings = settings;
        _logPath = logPath;
        _signIn = signIn;
        _lookUpPublicAddress = lookUpPublicAddress;
        _confirm = confirm;

        SuspendLayout();
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96F, 96F);
        Font = new Font("Segoe UI", 9F);
        Text = Title;
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        BackColor = Color.White;
        ClientSize = new Size(760, 560);
        MinimumSize = new Size(620, 420);
        StartPosition = FormStartPosition.CenterScreen;
        BuildLayout();
        ResumeLayout(performLayout: true);
        SetBusy(false);
    }

    internal IReadOnlyList<WhitelistRow> Rows => _rows;
    internal Button SaveButton { get; } = CreateMainButton("Save whitelist");
    internal Button UpdateButton { get; } = CreateMainButton("Update Azure firewalls");
    internal Button CancelUpdateButton { get; } = CreateMainButton("Cancel");
    internal Button SignInButton { get; } = CreateMainButton("Sign in");
    internal string Status => _status.Text;
    internal string Messages => _messages.Text;

    private bool HasUnsavedChanges => !_saved.SequenceEqual(EnteredEntries());

    private void BuildLayout()
    {
        SaveButton.Click += async (_, _) => await SaveWhitelistAsync();
        UpdateButton.Click += async (_, _) => await UpdateFirewallsAsync();
        UpdateButton.BackColor = Accent;
        UpdateButton.ForeColor = Color.White;
        UpdateButton.FlatStyle = FlatStyle.Flat;
        CancelUpdateButton.Visible = false;
        CancelUpdateButton.Click += (_, _) => _cancellation?.Cancel();
        SignInButton.Visible = false;
        SignInButton.Click += async (_, _) => await SignInAsync();

        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        buttons.Controls.AddRange([SaveButton, UpdateButton, SignInButton, CancelUpdateButton]);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(12) };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 60));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 40));
        layout.Controls.Add(_rowsPanel, 0, 0);
        layout.Controls.Add(buttons, 0, 1);
        layout.Controls.Add(_status, 0, 2);
        layout.Controls.Add(_messages, 0, 3);
        Controls.Add(layout);
    }

    protected override async void OnShown(EventArgs e)
    {
        base.OnShown(e);
        await SignInAsync();
    }

    /// <summary>The whitelist is kept in Azure, so there is nothing to show before this.</summary>
    internal async Task SignInAsync()
    {
        SignInButton.Visible = false;
        SetBusy(true);
        using var cancellation = _cancellation = new CancellationTokenSource();
        CancelUpdateButton.Visible = true;
        try
        {
            ShowStatus("Sign in to Azure in the browser window that opens.", SystemColors.ControlText);
            var session = await _signIn(cancellation.Token);
            Report($"Signed in to Azure as {session.User}.");

            ShowStatus("Reading the whitelist.", SystemColors.ControlText);
            ShowList(await session.Whitelist.LoadAsync(cancellation.Token));
            _session = session;
            ShowStatus("This is the whitelist saved in Azure.", SystemColors.ControlText);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            ShowStatus("Sign-in cancelled. Click \"Sign in\" to see the whitelist.", SystemColors.ControlText);
        }
        catch (Exception exception)
        {
            Report(exception.ToString());
            ShowStatus($"The whitelist cannot be shown. {FirstLine(exception)}", Danger);
        }
        finally
        {
            CancelUpdateButton.Visible = false;
            SignInButton.Visible = _session is null;
            _cancellation = null;
            SetBusy(false);
        }
    }

    private void ShowList(IReadOnlyList<WhitelistEntry> saved)
    {
        foreach (var row in _rows)
            row.Dispose();
        _rows.Clear();

        _saved = saved;
        foreach (var entry in saved)
            AddRow(entry);
        AddRow(new WhitelistEntry("", ""));
    }

    private void AddRow(WhitelistEntry entry)
    {
        var row = new WhitelistRow(entry);
        // The window scales only what it holds when it is created.
        var scale = DeviceDpi / 96F;
        row.Scale(new SizeF(scale, scale));
        row.DeleteButton.Click += (_, _) => DeleteRow(row);
        row.PublicAddressButton.Click += async (_, _) => await SetToPublicAddressAsync(row);
        _rows.Add(row);
        _rowsPanel.Controls.Add(row);
        // Docked to the top, the control in front is the lowest.
        row.BringToFront();
        row.TabIndex = _rows.Count;
        _rowsPanel.ScrollControlIntoView(row);
    }

    private void DeleteRow(WhitelistRow row)
    {
        if (row == _rows[^1])
        {
            // The empty row at the bottom always stays.
            row.AddressBox.Clear();
            row.NameBox.Clear();
            return;
        }

        _rows.Remove(row);
        row.Dispose();
        ShowStatus("Deleted from the list. Click \"Save whitelist\" to keep it that way.", SystemColors.ControlText);
    }

    private async Task SetToPublicAddressAsync(WhitelistRow row)
    {
        row.PublicAddressButton.Enabled = false;
        try
        {
            var address = await _lookUpPublicAddress(CancellationToken.None);
            if (!row.IsDisposed)
                row.AddressBox.Text = address;
            ShowStatus($"The public IP address of this PC is {address}.", SystemColors.ControlText);
        }
        catch (Exception exception)
        {
            ShowStatus(exception.Message, Danger);
        }
        finally
        {
            if (!row.IsDisposed)
                row.PublicAddressButton.Enabled = !_busy;
        }
    }

    /// <summary>Everything but the row at the bottom while that is empty.</summary>
    private WhitelistEntry[] EnteredEntries() =>
        _rows.Where(row => row != _rows[^1] || !row.IsEmpty).Select(row => row.Entry).ToArray();

    internal async Task<bool> SaveWhitelistAsync()
    {
        if (_busy || _session is not { } session)
            return false;
        var entries = EnteredEntries();
        if (Whitelist.FindProblem(entries) is { } problem)
        {
            ShowStatus($"Not saved. {problem.Problem}", Danger);
            var row = _rows[problem.Index];
            (row.Entry.Address.Length > 0 && row.Entry.Name.Length == 0 ? row.NameBox : row.AddressBox).Focus();
            return false;
        }

        SetBusy(true);
        ShowStatus("Saving the whitelist.", SystemColors.ControlText);
        try
        {
            await session.Whitelist.SaveAsync(entries);
        }
        catch (WhitelistChangedElsewhereException exception)
        {
            // Saving anyway would silently undo what was done on the other PC.
            ShowList(exception.Current);
            foreach (var (address, name) in entries.Except(exception.Current))
                Report($"Not saved: {address} {name}");
            ShowStatus("Not saved. The whitelist was changed on another PC and is now shown as it is there. Make your change again.", Danger);
            return false;
        }
        catch (Exception exception)
        {
            Report(exception.ToString());
            ShowStatus($"Not saved. {FirstLine(exception)}", Danger);
            return false;
        }
        finally
        {
            SetBusy(false);
        }

        _saved = entries;
        if (!_rows[^1].IsEmpty)
            AddRow(new WhitelistEntry("", ""));
        ShowStatus("Whitelist saved. The firewalls are not changed until you click \"Update Azure firewalls\".", Success);
        return true;
    }

    internal async Task UpdateFirewallsAsync()
    {
        // What is on the screen is what goes to Azure, so it is saved first.
        if (!await SaveWhitelistAsync())
            return;
        var whitelist = _saved;
        if (whitelist.Count == 0)
        {
            ShowStatus("The whitelist is empty. That would lock everyone out, so nothing was changed.", Danger);
            return;
        }

        SetBusy(true);
        using var cancellation = _cancellation = new CancellationTokenSource();
        CancelUpdateButton.Visible = true;
        var changing = false;
        try
        {
            _messages.Clear();
            ShowStatus("Reading the firewalls.", SystemColors.ControlText);
            var updater = new FirewallUpdater(_settings, _session!.Firewalls, new Progress<string>(Report), TimeSpan.FromSeconds(20));
            var plan = await updater.PlanAsync(whitelist, cancellation.Token);
            var ownAddress = await FindOwnAddressAsync(cancellation.Token);
            foreach (var note in plan.Notes)
                Report(note);

            // From here on it runs to the end: half the firewalls changed is no use.
            CancelUpdateButton.Visible = false;
            var decision = _confirm(this, plan, whitelist.Any(entry => entry.Address == ownAddress) ? null : ownAddress);
            if (!decision.Update)
            {
                ShowStatus("Cancelled. The firewalls were not changed.", SystemColors.ControlText);
                return;
            }

            changing = true;
            ShowStatus("Updating the firewalls. This takes a few minutes.", SystemColors.ControlText);
            var problems = await updater.ApplyAsync(whitelist, decision.StartSwitchedOff);
            if (problems.Count == 0)
                ShowStatus("Done. Every firewall is equal to the whitelist.", Success);
            else
                ShowStatus($"{problems.Count} of the firewalls could not be updated: " + string.Join(" ", problems), Danger);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            ShowStatus("Cancelled. The firewalls were not changed.", SystemColors.ControlText);
        }
        catch (Exception exception)
        {
            Report(exception.ToString());
            ShowStatus((changing ? "" : "The firewalls were not changed. ") + exception.Message, Danger);
        }
        finally
        {
            CancelUpdateButton.Visible = false;
            _cancellation = null;
            SetBusy(false);
        }
    }

    private async Task<string?> FindOwnAddressAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _lookUpPublicAddress(cancellationToken);
        }
        catch (InvalidOperationException exception)
        {
            // Only used for a warning.
            Report(exception.Message);
            return null;
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        _rowsPanel.Enabled = SaveButton.Enabled = UpdateButton.Enabled = !busy && _session is not null;
        if (!busy)
        {
            foreach (var row in _rows)
                row.PublicAddressButton.Enabled = true;
        }
    }

    /// <summary>Azure puts the whole answer of the server in the message.</summary>
    private static string FirstLine(Exception exception) => exception.Message.Split('\r', '\n')[0];

    private void ShowStatus(string text, Color color)
    {
        _status.ForeColor = color;
        _status.Text = text;
        Log(text);
    }

    private void Report(string message)
    {
        _messages.AppendText(message + Environment.NewLine);
        Log(message);
    }

    /// <summary>Everything also goes to a file, to look at after the window is closed.</summary>
    private void Log(string message)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_logPath)!);
            File.AppendAllText(_logPath, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {message}{Environment.NewLine}");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The window shows it anyway.
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing)
        {
            if (_session is null)
            {
                // Nothing to lose yet.
                _cancellation?.Cancel();
            }
            else if (_busy)
            {
                e.Cancel = true;
                MessageBox.Show(this, $"Wait until this has finished:\n\n{Status}", Title);
            }
            else if (HasUnsavedChanges)
            {
                var answer = MessageBox.Show(this, "Save the changes to the whitelist?", Title, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                e.Cancel = answer != DialogResult.No;
                if (answer == DialogResult.Yes)
                    SaveAndClose();
            }
        }

        base.OnFormClosing(e);
    }

    private async void SaveAndClose()
    {
        // Closing cannot wait for Azure, so the window closes once more afterwards.
        if (await SaveWhitelistAsync())
            Close();
    }

    private static Button CreateMainButton(string text) => new()
    {
        Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Padding = new Padding(10, 4, 10, 4), Margin = new Padding(3, 8, 6, 3),
        // All as high as the highest.
        Anchor = AnchorStyles.Top | AnchorStyles.Bottom
    };
}
