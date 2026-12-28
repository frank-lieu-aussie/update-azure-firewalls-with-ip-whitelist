using System.Text.Json;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

public sealed record NetworkSecurityGroupSettings(string DisplayName, string ResourceGroup, string Name, string[] Rules);

public sealed record SqlServerSettings(string DisplayName, string ResourceGroup, string Name, string[] KeepRules);

public sealed record VirtualMachineSettings(string DisplayName, string ResourceGroup, string Name, string[] WindowsFirewallRules);

public sealed record WhitelistFileSettings(string StorageAccount, string Container, string Name);

public sealed record AppSettings(
    string AzureTenantId,
    string AzureSubscriptionId,
    WhitelistFileSettings WhitelistFile,
    NetworkSecurityGroupSettings[] NetworkSecurityGroups,
    SqlServerSettings[] SqlServers,
    VirtualMachineSettings[] VirtualMachines)
{
    private static readonly JsonSerializerOptions Options = new()
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };

    public static AppSettings Load(string path) =>
        JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Options)
        ?? throw new InvalidOperationException($"{path} is empty.");
}
