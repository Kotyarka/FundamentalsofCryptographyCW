using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CryptoCourse.Contracts;

namespace CryptoCourse.Client.Services;

public sealed class ApiService(HttpClient client)
{
    private AuthenticationHeaderValue? _authorization;

    public void Logout() => _authorization = null;

    public async Task<HttpStatusCode> RegisterAsync(string login, string password, CancellationToken token = default)
    {
        using var response = await client.PostAsJsonAsync("api/auth/register", new Credentials(login, password), token);
        return response.StatusCode;
    }

    public async Task<bool> LoginAsync(string login, string password, CancellationToken token = default)
    {
        Logout();
        using var response = await client.PostAsJsonAsync("api/auth/login", new Credentials(login, password), token);
        if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized)
            return false;

        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<LoginResponse>(token);
        if (string.IsNullOrWhiteSpace(result?.Token))
            throw new InvalidDataException("Сервер не вернул токен.");

        _authorization = new AuthenticationHeaderValue("Bearer", result.Token);
        return true;
    }

    public async Task<FileEntry[]> GetFilesAsync(CancellationToken token = default)
    {
        using var request = FileRequest(HttpMethod.Get, "api/files");
        using var response = await client.SendAsync(request, token);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<FileEntry[]>(token)
            ?? throw new InvalidDataException("Сервер не вернул список файлов.");
    }

    public async Task UploadAsync(string originalPath, Stream input, CancellationToken token = default)
    {
        using var request = FileRequest(HttpMethod.Post, "api/files?path=" + Uri.EscapeDataString(originalPath + ".koty"));
        request.Content = new StreamContent(input);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var response = await client.SendAsync(request, token);
        response.EnsureSuccessStatusCode();
    }

    public async Task DownloadAsync(string path, Stream output, CancellationToken token = default)
    {
        using var request = FileRequest(HttpMethod.Get, "api/files/content?path=" + Uri.EscapeDataString(path));
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        response.EnsureSuccessStatusCode();
        await response.Content.CopyToAsync(output, token);
    }

    private HttpRequestMessage FileRequest(HttpMethod method, string url)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = _authorization;
        return request;
    }
}
