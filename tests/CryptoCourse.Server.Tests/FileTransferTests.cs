using System.Net;
using CryptoCourse.Client.Services;
using CryptoCourse.Cryptography;
using CryptoCourse.Server.Endpoints;
using CryptoCourse.Server.Persistence;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class FileTransferTests
{
    [Theory]
    [InlineData(false, CipherMode.CBC, PaddingMode.PKCS7, "report.tar.gz")]
    [InlineData(true, CipherMode.RandomDelta, PaddingMode.Zeros, "данные.koty")]
    public async Task NewClientRestoresFileWithoutOverwritingExistingFiles(
        bool camellia, CipherMode mode, PaddingMode padding, string name)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connection));
        builder.Services.AddUserAuthentication();
        await using var app = builder.Build();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await db.Database.EnsureCreatedAsync();
        }
        var data = Directory.CreateTempSubdirectory("CryptoCourse-");
        try
        {
            app.MapAuthEndpoints();
            app.MapFileEndpoints(data.FullName);
            app.Urls.Add("http://127.0.0.1:0");
            await app.StartAsync();
            using var http = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
            FileTransfer NewTransfer(ApiService api) => new(api, new FileEncryptionService(
                new byte[16], camellia ? new Camellia() : new RC6(), mode, padding));

            var owner = new ApiService(http);
            Assert.Equal(HttpStatusCode.Created, await owner.RegisterAsync("owner", "first-password"));
            Assert.True(await owner.LoginAsync("owner", "first-password"));
            var bytes = new byte[131079];
            Random.Shared.NextBytes(bytes.AsSpan(0, 131071));
            using var source = new MemoryStream(bytes);
            await NewTransfer(owner).UploadAsync(name, source);
            var path = "/" + name + ".koty";
            Assert.Equal(path, Assert.Single(await owner.GetFilesAsync()).Path);
            owner.Logout();
            var stored = Path.Combine(data.FullName, "files", "1", name + ".koty");
            Assert.NotEqual(bytes, await File.ReadAllBytesAsync(stored));

            var other = new ApiService(http);
            Assert.Equal(HttpStatusCode.Created, await other.RegisterAsync("other", "second-password"));
            Assert.True(await other.LoginAsync("other", "second-password"));
            Assert.Empty(await other.GetFilesAsync());
            var denied = await Assert.ThrowsAsync<HttpRequestException>(
                () => NewTransfer(other).DownloadAsync(path, data.FullName));
            Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);

            var returning = new ApiService(http);
            Assert.True(await returning.LoginAsync("owner", "first-password"));
            var receiver = NewTransfer(returning);
            var result = await receiver.DownloadAsync(path, data.FullName);
            Assert.Equal(Path.Combine(data.FullName, name), result);
            await Assert.ThrowsAsync<IOException>(() => receiver.DownloadAsync(path, data.FullName));
            Assert.Equal(bytes, await File.ReadAllBytesAsync(result));

            await File.WriteAllBytesAsync(stored, [1]);
            var empty = data.CreateSubdirectory("empty");
            await Assert.ThrowsAsync<EndOfStreamException>(() => receiver.DownloadAsync(path, empty.FullName));
            Assert.Empty(empty.GetFiles());
        }
        finally
        {
            await app.StopAsync();
            data.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task InterruptedDownloadLeavesNoPartialFile()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using var app = builder.Build();
        app.MapGet("/api/files/content", async (HttpResponse response) =>
        {
            response.ContentLength = 1024;
            await response.Body.WriteAsync(new byte[64]);
            await response.Body.FlushAsync();
        });
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync();
        using var http = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
        var transfer = new FileTransfer(new ApiService(http), new FileEncryptionService(new byte[16]));
        var folder = Directory.CreateTempSubdirectory("CryptoCourse-");
        try
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => transfer.DownloadAsync("/test.bin.koty", folder.FullName));
            Assert.Empty(folder.GetFiles());
        }
        finally
        {
            await app.StopAsync();
            folder.Delete(recursive: true);
        }
    }
}
