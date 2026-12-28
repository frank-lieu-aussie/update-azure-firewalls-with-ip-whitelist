using System.Runtime.CompilerServices;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

internal static class ScreenScaling
{
    /// <summary>Windows are scaled to the screen as in the app itself; otherwise the tests always see 100%.</summary>
    [ModuleInitializer]
    internal static void UseThatOfTheScreen() => Application.SetHighDpiMode(HighDpiMode.SystemAware);
}
