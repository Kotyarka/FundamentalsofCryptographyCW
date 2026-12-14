using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using CryptoCourse.Contracts;
using CryptoCourse.Server.Endpoints;
using CryptoCourse.Server.Persistence;
using CryptoCourse.Server.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class LoginTests
{
    [Fact]
    public async Task LoginGrantsAccessToRegisteredUserOnly()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connection));
        builder.Services.AddUserAuthentication();

        await using var app = builder.Build();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.EnsureCreatedAsync();
        app.MapAuthEndpoints();
        app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")!.Value).RequireAuthorization();
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync();

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single() + "/api/auth/") };
        var credentials = new Credentials("student", "test-password");
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/me")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("login", new Credentials("", ""))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("login", credentials)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await client.PostAsJsonAsync("register", credentials)).StatusCode);
        var wrong = credentials with { Password = "wrong" };
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("login", wrong)).StatusCode);

        var response = await client.PostAsJsonAsync("login", credentials);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var login = await response.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(login);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
        var user = await db.Users.SingleAsync();
        Assert.Equal(user.Id.ToString(), await client.GetStringAsync("/me"));

        var otherServer = new JwtService();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", otherServer.CreateToken(user.Id));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/me")).StatusCode);
    }
}
