using CryptoCourse.Server.Models;
using CryptoCourse.Server.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class AppDbContextTests
{
    [Fact]
    public async Task UserSurvivesReopeningDatabase()
    {
        var path = Path.GetTempFileName();
        try
        {
            var connection = new SqliteConnectionStringBuilder { DataSource = path, Pooling = false };
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite(connection.ConnectionString).Options;
            await using (var db = new AppDbContext(options))
            {
                Assert.True(await db.Database.EnsureCreatedAsync());
                db.Users.Add(new User { Login = "student", PasswordHash = "test-hash" });
                await db.SaveChangesAsync();
            }

            await using var reopened = new AppDbContext(options);
            Assert.False(await reopened.Database.EnsureCreatedAsync());
            var user = await reopened.Users.SingleAsync();
            Assert.True(user.Id > 0);
            Assert.Equal("student", user.Login);
            Assert.Equal("test-hash", user.PasswordHash);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task DuplicateLoginIsRejectedBySqlite()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite("Data Source=:memory:").Options;
        await using var db = new AppDbContext(options);
        await db.Database.OpenConnectionAsync();
        await db.Database.EnsureCreatedAsync();

        db.Users.Add(new User { Login = "student", PasswordHash = "hash1" });
        await db.SaveChangesAsync();
        db.Users.Add(new User { Login = "student", PasswordHash = "hash2" });
        var error = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        var sqlite = Assert.IsType<SqliteException>(error.InnerException);
        Assert.Contains("UNIQUE constraint failed: Users.Login", sqlite.Message);
    }
}
