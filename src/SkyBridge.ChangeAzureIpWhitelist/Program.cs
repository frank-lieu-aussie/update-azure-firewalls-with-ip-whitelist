namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();

        try
        {
            var settings = AppSettings.Load(Path.Combine(AppContext.BaseDirectory, "appsettings.json"));
            Application.Run(new MainForm(
                settings,
                Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "SkyBridge", "ChangeAzureIpWhitelist", "log.txt"),
                cancellationToken => AzureSession.SignInWithBrowserAsync(settings, cancellationToken),
                PublicAddress.LookUpAsync,
                UpdateConfirmation.Ask));
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, MainForm.Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
