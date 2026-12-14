using CryptoCourse.Contracts;
using CryptoCourse.Server.Models;
using CryptoCourse.Server.Persistence;
using CryptoCourse.Server.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace CryptoCourse.Server.Endpoints;

public static class AuthEndpoints
{
    public static void AddUserAuthentication(this IServiceCollection services)
    {
        services.AddScoped<IPasswordHasher<User>, PasswordHasher<User>>();
        var jwt = new JwtService();
        services.AddSingleton(jwt);
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(jwt.Configure);
        services.AddAuthorization();
    }

    public static void MapAuthEndpoints(this WebApplication app)
    {
        app.MapPost("/api/auth/register", Register);
        app.MapPost("/api/auth/login", Login);
    }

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

    public static async Task<IResult> Login(Credentials credentials, AppDbContext db,
        IPasswordHasher<User> hasher, JwtService jwt)
    {
        if (string.IsNullOrWhiteSpace(credentials.Login) || string.IsNullOrWhiteSpace(credentials.Password))
            return Results.BadRequest();

        var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Login == credentials.Login);
        if (user is null || hasher.VerifyHashedPassword(user, user.PasswordHash, credentials.Password)
            == PasswordVerificationResult.Failed)
            return Results.Unauthorized();

        return Results.Ok(new LoginResponse(jwt.CreateToken(user.Id)));
    }
}
