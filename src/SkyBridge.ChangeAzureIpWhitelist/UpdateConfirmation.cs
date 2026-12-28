using System.Text;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <param name="StartSwitchedOff">Whether to start machines that are switched off, to update them too.</param>
public sealed record UpdateDecision(bool Update, bool StartSwitchedOff);

/// <summary>Shows what is about to change and asks whether to go ahead.</summary>
internal static class UpdateConfirmation
{
    public static UpdateDecision Ask(IWin32Window owner, UpdatePlan plan, string? missingOwnAddress)
    {
        var update = new TaskDialogButton("Update");
        var page = new TaskDialogPage
        {
            Caption = MainForm.Title,
            Heading = missingOwnAddress is null
                ? "Update the Azure firewalls?"
                : $"This PC ({missingOwnAddress}) is not on the whitelist. Update anyway?",
            Text = Describe(plan, missingOwnAddress),
            Icon = missingOwnAddress is null ? TaskDialogIcon.Information : TaskDialogIcon.Warning,
            Buttons = { update, TaskDialogButton.Cancel },
            DefaultButton = missingOwnAddress is null ? update : TaskDialogButton.Cancel,
            SizeToContent = true
        };
        if (plan.SwitchedOff.Count > 0)
        {
            page.Verification = new TaskDialogVerificationCheckBox(
                $"Start the {Names(plan)} to update its Windows Firewall too, then switch it off again (a few minutes)",
                isChecked: true);
        }

        var pressed = TaskDialog.ShowDialog(owner, page);
        return new UpdateDecision(pressed == update, page.Verification?.Checked == true);
    }

    internal static string Describe(UpdatePlan plan, string? missingOwnAddress)
    {
        var text = new StringBuilder();
        if (missingOwnAddress is not null)
            text.AppendLine("You would lose remote desktop and database access from here.").AppendLine();

        if (plan.Changes.Count == 0)
            text.AppendLine("The Azure firewalls already match the whitelist.");
        foreach (var change in plan.Changes)
        {
            text.AppendLine(change.Firewall);
            if (change.Added.Count > 0)
                text.AppendLine($"    add {string.Join(", ", change.Added)}");
            if (change.Removed.Count > 0)
                text.AppendLine($"    REMOVE {string.Join(", ", change.Removed)}");
        }

        text.AppendLine().Append("The Windows Firewall inside the servers is updated as well.");
        if (plan.SwitchedOff.Count > 0)
            text.Append($" The {Names(plan)} is switched off at the moment.");
        return text.ToString();
    }

    private static string Names(UpdatePlan plan) =>
        string.Join(" and ", plan.SwitchedOff.Select(machine => machine.DisplayName.ToLowerInvariant()));
}
