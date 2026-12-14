using System.Net;
using CryptoCourse.Client.Services;
using CryptoCourse.Contracts;
using CryptoCourse.Server.Endpoints;
using CryptoCourse.Server.Persistence;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class ApiServiceTests
{
    [Fact]
    public async Task ClientTransfersBytesAndClearsPreviousLoginOnFailure()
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
            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
            var api = new ApiService(client);
            Assert.Equal(HttpStatusCode.Created, await api.RegisterAsync("student", "test-password"));
            Assert.Equal(HttpStatusCode.Conflict, await api.RegisterAsync("student", "test-password"));
            Assert.True(await api.LoginAsync("student", "test-password"));
            Assert.Empty(await api.GetFilesAsync());

            const string path = "/docs/отчёт & #1.tar.gz";
            const string encryptedPath = "/docs/отчёт & #1.tar.gz.koty";
            var bytes = new byte[1024 * 1024];
            Random.Shared.NextBytes(bytes);
            await api.UploadAsync(path, new MemoryStream(bytes));
            Assert.Equal(new FileEntry(encryptedPath, bytes.Length), Assert.Single(await api.GetFilesAsync()));
            using var output = new MemoryStream();
            await api.DownloadAsync(encryptedPath, output);
            Assert.Equal(bytes, output.ToArray());

            var duplicate = await Assert.ThrowsAsync<HttpRequestException>(
                () => api.UploadAsync(path, new MemoryStream(bytes)));
            Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
            var missing = await Assert.ThrowsAsync<HttpRequestException>(
                () => api.DownloadAsync("/missing", Stream.Null));
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);

            api.Logout();
            var loggedOut = await Assert.ThrowsAsync<HttpRequestException>(() => api.GetFilesAsync());
            Assert.Equal(HttpStatusCode.Unauthorized, loggedOut.StatusCode);
            Assert.True(await api.LoginAsync("student", "test-password"));
            Assert.Single(await api.GetFilesAsync());

            Assert.False(await api.LoginAsync("student", "wrong"));
            var denied = await Assert.ThrowsAsync<HttpRequestException>(() => api.GetFilesAsync());
            Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        }
        finally
        {
            await app.StopAsync();
            data.Delete(recursive: true);
        }
    }
}
