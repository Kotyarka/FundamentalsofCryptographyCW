using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CryptoCourse.Contracts;
using CryptoCourse.Server.Endpoints;
using CryptoCourse.Server.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class FileEndpointsTests
{
    [Fact]
    public async Task ListReturnsOnlyCurrentUsersFiles()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddUserAuthentication();
        await using var app = builder.Build();
        var jwt = app.Services.GetRequiredService<JwtService>();
        var data = Directory.CreateTempSubdirectory("CryptoCourse-");
        try
        {
            app.MapFileEndpoints(data.FullName);
            app.Urls.Add("http://127.0.0.1:0");
            await app.StartAsync();
            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
            const string url = "/api/files";
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(url)).StatusCode);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(1));
            Assert.Empty((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            var first = Path.Combine(data.FullName, "files", "1");
            Assert.True(Directory.Exists(first));
            Directory.CreateDirectory(Path.Combine(first, "docs"));
            await File.WriteAllBytesAsync(Path.Combine(first, "docs", "тест 1.bin"), [1, 2, 3]);
            await File.WriteAllBytesAsync(Path.Combine(first, "empty.bin"), []);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(2));
            Assert.Empty((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            var second = Directory.CreateDirectory(Path.Combine(data.FullName, "files", "2", "docs"));
            await File.WriteAllBytesAsync(Path.Combine(second.FullName, "тест 1.bin"), [4]);
            var only = Assert.Single((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            Assert.Equal(new FileEntry("/docs/тест 1.bin", 1), only);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(1));
            var entries = await client.GetFromJsonAsync<FileEntry[]>(url);
            Assert.NotNull(entries);
            Assert.Equal(2, entries.Length);
            Assert.Contains(new FileEntry("/docs/тест 1.bin", 3), entries);
            Assert.Contains(new FileEntry("/empty.bin", 0), entries);
        }
        finally
        {
            data.Delete(recursive: true);
        }
    }
}
