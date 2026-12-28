namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <summary>One line of the list: address, name, "Delete" and "Set to my public IP".</summary>
internal sealed class WhitelistRow : TableLayoutPanel
{
    /// <summary>As wide as the column, and halfway up the row like the buttons.</summary>
    private const AnchorStyles Middle = AnchorStyles.Left | AnchorStyles.Right;

    public WhitelistRow(WhitelistEntry entry)
    {
        AddressBox = new TextBox { Text = entry.Address, PlaceholderText = "IP address", AccessibleName = "IP address", Anchor = Middle };
        NameBox = new TextBox { Text = entry.Name, PlaceholderText = "Name", AccessibleName = "Name", Anchor = Middle };
        DeleteButton = CreateButton("Delete");
        PublicAddressButton = CreateButton("Set to my public IP");

        Dock = DockStyle.Top;
        AutoSize = true;
        ColumnCount = 4;
        RowCount = 1;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 35));
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 65));
        ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        Controls.Add(AddressBox, 0, 0);
        Controls.Add(NameBox, 1, 0);
        Controls.Add(DeleteButton, 2, 0);
        Controls.Add(PublicAddressButton, 3, 0);
    }

    public TextBox AddressBox { get; }
    public TextBox NameBox { get; }
    public Button DeleteButton { get; }
    public Button PublicAddressButton { get; }

    public WhitelistEntry Entry => new(AddressBox.Text.Trim(), NameBox.Text.Trim());

    public bool IsEmpty => Entry is { Address: "", Name: "" };

    private static Button CreateButton(string text) => new()
    {
        Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(4, 0, 4, 0)
    };
}
