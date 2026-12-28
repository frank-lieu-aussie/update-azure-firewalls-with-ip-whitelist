using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist;

/// <summary>The whitelist was saved by someone else, such as this app on another PC, since it was loaded.</summary>
public sealed class WhitelistChangedElsewhereException(IReadOnlyList<WhitelistEntry> current)
    : Exception("The whitelist was changed on another PC.")
{
    /// <summary>What is saved now.</summary>
    public IReadOnlyList<WhitelistEntry> Current => current;
}

public interface IWhitelistStore
{
    /// <summary>Empty when nothing has been saved yet.</summary>
    Task<IReadOnlyList<WhitelistEntry>> LoadAsync(CancellationToken cancellationToken);

    /// <exception cref="WhitelistChangedElsewhereException">
    /// Nothing was saved. The current list counts as loaded from here on.
    /// </exception>
    Task SaveAsync(IReadOnlyList<WhitelistEntry> entries);
}

/// <summary>Keeps the whitelist in a file in Azure storage.</summary>
public sealed class AzureWhitelistStore(BlobClient file) : IWhitelistStore
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    private IReadOnlyList<WhitelistEntry> _loaded = [];

    /// <summary>Azure's mark of the version that was loaded; null when there was no file.</summary>
    private ETag? _version;

    public AzureWhitelistStore(WhitelistFileSettings settings, TokenCredential credential)
        : this(new BlobClient(
            new Uri($"https://{settings.StorageAccount}.blob.core.windows.net/{settings.Container}/{settings.Name}"),
            credential))
    {
    }

    public async Task<IReadOnlyList<WhitelistEntry>> LoadAsync(CancellationToken cancellationToken)
    {
        try
        {
            var download = (await file.DownloadContentAsync(cancellationToken)).Value;
            _loaded = JsonSerializer.Deserialize<WhitelistEntry[]>(download.Content) ?? [];
            _version = download.Details.ETag;
        }
        catch (RequestFailedException exception) when (exception.ErrorCode == BlobErrorCode.BlobNotFound)
        {
            _loaded = [];
            _version = null;
        }
        catch (JsonException exception)
        {
            throw new InvalidOperationException($"The saved whitelist cannot be read: {file.Uri}", exception);
        }

        return _loaded;
    }

    public async Task SaveAsync(IReadOnlyList<WhitelistEntry> entries)
    {
        // Azure itself refuses when the file is no longer the one that was loaded.
        var unchangedSinceLoaded = _version is { } version
            ? new BlobRequestConditions { IfMatch = version }
            : new BlobRequestConditions { IfNoneMatch = ETag.All };
        try
        {
            if (_version is not null && entries.SequenceEqual(_loaded))
            {
                await file.GetPropertiesAsync(unchangedSinceLoaded);
                return;
            }

            var saved = await file.UploadAsync(
                BinaryData.FromObjectAsJson(entries, Options),
                new BlobUploadOptions
                {
                    Conditions = unchangedSinceLoaded,
                    HttpHeaders = new BlobHttpHeaders { ContentType = "application/json" }
                });
            _loaded = entries;
            _version = saved.Value.ETag;
        }
        // 412: another version. 409: a file where there was none. 404: deleted.
        catch (RequestFailedException exception) when (exception.Status is 404 or 409 or 412)
        {
            // The same list saved elsewhere, or by an attempt whose answer got lost, is fine.
            var current = await LoadAsync(CancellationToken.None);
            if (!current.SequenceEqual(entries))
                throw new WhitelistChangedElsewhereException(current);
        }
    }
}
