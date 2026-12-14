using CryptoCourse.Contracts;
using CryptoCourse.Server.Endpoints;
using CryptoCourse.Server.Models;
using CryptoCourse.Server.Persistence;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class RegistrationTests
{
    private readonly PasswordHasher<User> _hasher = new();

    private static async Task<AppDbContext> CreateDatabase()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite("Data Source=:memory:").Options;
        var db = new AppDbContext(options);
        await db.Database.OpenConnectionAsync();
        await db.Database.EnsureCreatedAsync();
        return db;
    }

    [Fact]
    public async Task RegistrationStoresHashAndDuplicateDoesNotReplaceIt()
    {
        await using var db = await CreateDatabase();
        var credentials = new Credentials("student", "test-password");
        var created = await AuthEndpoints.Register(credentials, db, _hasher);
        Assert.Equal(201, Assert.IsAssignableFrom<IStatusCodeHttpResult>(created).StatusCode);

        var duplicate = await AuthEndpoints.Register(new Credentials("student", "other"), db, _hasher);
        Assert.Equal(409, Assert.IsAssignableFrom<IStatusCodeHttpResult>(duplicate).StatusCode);

        var user = await db.Users.AsNoTracking().SingleAsync();
        Assert.Equal(credentials.Login, user.Login);
        Assert.NotEqual(credentials.Password, user.PasswordHash);
        Assert.Equal(PasswordVerificationResult.Success,
            _hasher.VerifyHashedPassword(user, user.PasswordHash, credentials.Password));
    }

    [Theory]
    [InlineData("", "password")]
    [InlineData("  ", "password")]
    [InlineData("student", "")]
    [InlineData("student", "  ")]
    public async Task InvalidCredentialsDoNotCreateUser(string login, string password)
    {
        await using var db = await CreateDatabase();
        var result = await AuthEndpoints.Register(new Credentials(login, password), db, _hasher);
        Assert.Equal(400, Assert.IsAssignableFrom<IStatusCodeHttpResult>(result).StatusCode);
        Assert.False(await db.Users.AnyAsync());
    }
}
