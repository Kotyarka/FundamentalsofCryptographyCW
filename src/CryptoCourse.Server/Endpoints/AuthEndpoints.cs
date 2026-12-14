using CryptoCourse.Contracts;
using CryptoCourse.Server.Models;
using CryptoCourse.Server.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace CryptoCourse.Server.Endpoints;

public static class AuthEndpoints
{
    public static async Task<IResult> Register(Credentials credentials, AppDbContext db,
        IPasswordHasher<User> hasher)
    {
        if (string.IsNullOrWhiteSpace(credentials.Login) || string.IsNullOrWhiteSpace(credentials.Password))
            return Results.BadRequest();

        var user = new User { Login = credentials.Login, PasswordHash = "" };
        user.PasswordHash = hasher.HashPassword(user, credentials.Password);
        int added = await db.Database.ExecuteSqlAsync($"""
            INSERT INTO Users (Login, PasswordHash) VALUES ({user.Login}, {user.PasswordHash})
            ON CONFLICT(Login) DO NOTHING
            """);
        return added == 1 ? Results.Created() : Results.Conflict();
    }
}
