using System.Net;
using System.Net.Http.Headers;
using Azure;
using Azure.Core.Pipeline;
using Azure.Storage.Blobs;

namespace FrontEdge.SkyBridge.ChangeAzureIpWhitelist.Tests;

/// <summary>Two PCs working on one file, with a stand-in for Azure storage that follows its rules on versions.</summary>
public class AzureWhitelistStoreTests
{
    private static readonly WhitelistEntry Home = new("1.1.1.1", "Home é");
    private static readonly WhitelistEntry Office = new("2.2.2.2", "Office");

    private readonly FakeStorage _storage = new();

    private sealed class FakeStorage : HttpMessageHandler
    {
        public byte[]? File { get; set; }
        public int Version { get; set; } = 1;
        public int Writes { get; private set; }
        public string? Error { get; set; }

        /// <summary>The file is written, but the answer never arrives.</summary>
        public bool LoseNextAnswer { get; set; }

        private string Tag => $"\"0x{Version}\"";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Error is not null)
                return Refuse(HttpStatusCode.Forbidden, Error);

            var write = request.Method == HttpMethod.Put;
            if (request.Headers.IfNoneMatch.Count > 0 && File is not null)
                return Refuse(HttpStatusCode.Conflict, "BlobAlreadyExists");
            if (request.Headers.IfMatch.Count > 0 && File is not null && request.Headers.IfMatch.Single().Tag != Tag)
                return Refuse(HttpStatusCode.PreconditionFailed, "ConditionNotMet");
            if (File is null && (!write || request.Headers.IfMatch.Count > 0))
                return write ? Refuse(HttpStatusCode.PreconditionFailed, "ConditionNotMet") : Refuse(HttpStatusCode.NotFound, "BlobNotFound");

            if (write)
            {
                File = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
                Version++;
                Writes++;
                if (LoseNextAnswer)
                {
                    LoseNextAnswer = false;
                    throw new HttpRequestException("connection lost");
                }
            }

            var response = new HttpResponseMessage(write ? HttpStatusCode.Created : HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(write || request.Method == HttpMethod.Head ? [] : File!)
            };
            response.Headers.ETag = new EntityTagHeaderValue(Tag);
            response.Content.Headers.LastModified = DateTimeOffset.UtcNow;
            response.Headers.Add("x-ms-blob-type", "BlockBlob");
            return response;
        }

        private static HttpResponseMessage Refuse(HttpStatusCode status, string code)
        {
            var response = new HttpResponseMessage(status) { Content = new ByteArrayContent([]) };
            response.Headers.Add("x-ms-error-code", code);
            return response;
        }
    }

    private AzureWhitelistStore Pc()
    {
        var options = new BlobClientOptions { Transport = new HttpClientTransport(new HttpClient(_storage, disposeHandler: false)) };
        options.Retry.Delay = options.Retry.MaxDelay = TimeSpan.FromMilliseconds(1);
        return new AzureWhitelistStore(new BlobClient(new Uri("https://account.blob.core.windows.net/container/whitelist.json"), options));
    }

    [Fact]
    public async Task List_saved_on_one_pc_is_shown_on_another()
    {
        var first = Pc();
        Assert.Empty(await first.LoadAsync(default));
        await first.SaveAsync([Home]);
        await first.SaveAsync([Home, Office]);

        Assert.Equal([Home, Office], await Pc().LoadAsync(default));
    }

    [Fact]
    public async Task Change_made_on_another_pc_is_not_overwritten()
    {
        await Pc().SaveAsync([Home]);
        var first = Pc();
        var second = Pc();
        await first.LoadAsync(default);
        await second.LoadAsync(default);
        await second.SaveAsync([Home, Office]);

        var refused = await Assert.ThrowsAsync<WhitelistChangedElsewhereException>(() => first.SaveAsync([]));

        Assert.Equal([Home, Office], refused.Current);
        Assert.Equal([Home, Office], await Pc().LoadAsync(default));
        // That list counts as loaded, so the next change can be saved.
        await first.SaveAsync([Office]);
        Assert.Equal([Office], await Pc().LoadAsync(default));
    }

    [Fact]
    public async Task First_list_of_another_pc_is_not_overwritten()
    {
        var first = Pc();
        await first.LoadAsync(default);
        await Pc().SaveAsync([Home]);

        Assert.Equal([Home], (await Assert.ThrowsAsync<WhitelistChangedElsewhereException>(() => first.SaveAsync([Office]))).Current);
    }

    /// <summary>"Update Azure firewalls" saves first, also when nothing was changed on this PC.</summary>
    [Fact]
    public async Task Saving_an_unchanged_list_writes_nothing_but_notices_changes_made_elsewhere()
    {
        await Pc().SaveAsync([Home]);
        var first = Pc();
        await first.LoadAsync(default);

        await first.SaveAsync([Home]);
        Assert.Equal(1, _storage.Writes);

        var second = Pc();
        await second.LoadAsync(default);
        await second.SaveAsync([Office]);
        Assert.Equal([Office], (await Assert.ThrowsAsync<WhitelistChangedElsewhereException>(() => first.SaveAsync([Home]))).Current);
    }

    [Fact]
    public async Task Deleted_file_is_noticed()
    {
        var first = Pc();
        await first.LoadAsync(default);
        await first.SaveAsync([Home]);
        _storage.File = null;

        Assert.Empty((await Assert.ThrowsAsync<WhitelistChangedElsewhereException>(() => first.SaveAsync([Home]))).Current);
    }

    /// <summary>Azure's library then tries again, and finds the version it has just written itself.</summary>
    [Fact]
    public async Task Save_whose_answer_got_lost_is_not_taken_for_a_change_made_elsewhere()
    {
        var first = Pc();
        await first.LoadAsync(default);
        await first.SaveAsync([Home]);
        _storage.LoseNextAnswer = true;

        await first.SaveAsync([Office]);
        await first.SaveAsync([Home, Office]);

        Assert.Equal([Home, Office], await Pc().LoadAsync(default));
    }

    [Fact]
    public async Task Damaged_file_is_reported_and_kept()
    {
        _storage.File = "[{"u8.ToArray();

        Assert.Contains("whitelist.json", (await Assert.ThrowsAsync<InvalidOperationException>(() => Pc().LoadAsync(default))).Message);
        Assert.Equal("[{"u8.ToArray(), _storage.File);
    }

    [Fact]
    public async Task Refused_access_is_an_error_and_not_an_empty_list()
    {
        _storage.Error = "AuthorizationPermissionMismatch";

        await Assert.ThrowsAsync<RequestFailedException>(() => Pc().LoadAsync(default));
        await Assert.ThrowsAsync<RequestFailedException>(() => Pc().SaveAsync([Home]));
    }
}
