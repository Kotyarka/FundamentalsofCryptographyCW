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
    public async Task FileOperationsKeepUsersFilesSeparate()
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
            const string path = "/docs/тест 1.bin";
            string ContentUrl(string name) => url + "/content?path=" + Uri.EscapeDataString(name);
            async Task<HttpStatusCode> Delete(string name)
            {
                using var response = await client.DeleteAsync(url + "?path=" + Uri.EscapeDataString(name));
                return response.StatusCode;
            }

            async Task<HttpStatusCode> Upload(string name, byte[] bytes)
            {
                using var content = new ByteArrayContent(bytes);
                using var response = await client.PostAsync(url + "?path=" + Uri.EscapeDataString(name), content);
                return response.StatusCode;
            }

            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(url)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, await Upload(path, [1]));
            Assert.Equal(HttpStatusCode.Unauthorized, await Delete(path));
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(ContentUrl(path))).StatusCode);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(1));
            Assert.Empty((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            var first = Path.Combine(data.FullName, "files", "1");
            Assert.True(Directory.Exists(first));
            foreach (var invalid in new[] { "relative", "/", "/docs/", "/../other", "/docs//file" })
            {
                Assert.Equal(HttpStatusCode.BadRequest, await Upload(invalid, [1]));
                Assert.Equal(HttpStatusCode.BadRequest, await Delete(invalid));
                Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(ContentUrl(invalid))).StatusCode);
            }
            byte[] original = [0, 255, 3];
            Assert.Equal(HttpStatusCode.Created, await Upload(path, original));
            Assert.Equal(HttpStatusCode.Conflict, await Upload(path, [9]));
            Assert.Equal(HttpStatusCode.Created, await Upload("/empty.bin", []));
            Assert.Empty(await client.GetByteArrayAsync(ContentUrl("/empty.bin")));
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(ContentUrl("/docs"))).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, await Delete("/docs"));

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(2));
            Assert.Empty((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(ContentUrl(path))).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, await Delete(path));
            Assert.Equal(HttpStatusCode.Created, await Upload(path, [4]));
            Assert.Equal(new byte[] { 4 }, await client.GetByteArrayAsync(ContentUrl(path)));
            Assert.Equal(original, await File.ReadAllBytesAsync(Path.Combine(first, "docs", "тест 1.bin")));
            var only = Assert.Single((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            Assert.Equal(new FileEntry("/docs/тест 1.bin", 1), only);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(1));
            using var download = await client.GetAsync(ContentUrl(path));
            Assert.Equal(HttpStatusCode.OK, download.StatusCode);
            Assert.Equal("application/octet-stream", download.Content.Headers.ContentType?.MediaType);
            Assert.Equal(original, await download.Content.ReadAsByteArrayAsync());
            var entries = await client.GetFromJsonAsync<FileEntry[]>(url);
            Assert.NotNull(entries);
            Assert.Equal(2, entries.Length);
            Assert.Contains(new FileEntry("/docs/тест 1.bin", 3), entries);
            Assert.Contains(new FileEntry("/empty.bin", 0), entries);
            Assert.Empty(Directory.GetFiles(Path.Combine(data.FullName, "files")));

            Assert.Equal(HttpStatusCode.NoContent, await Delete(path));
            Assert.False(File.Exists(Path.Combine(first, "docs", "тест 1.bin")));
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(ContentUrl(path))).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, await Delete(path));
            var remaining = Assert.Single((await client.GetFromJsonAsync<FileEntry[]>(url))!);
            Assert.Equal(new FileEntry("/empty.bin", 0), remaining);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", jwt.CreateToken(2));
            Assert.Equal(new byte[] { 4 }, await client.GetByteArrayAsync(ContentUrl(path)));
        }
        finally
        {
            data.Delete(recursive: true);
        }
    }
}
