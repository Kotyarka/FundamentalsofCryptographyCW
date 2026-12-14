using System.Security.Claims;
using CryptoCourse.Contracts;

namespace CryptoCourse.Server.Endpoints;

public static class FileEndpoints
{
    public static void MapFileEndpoints(this WebApplication app, string dataDirectory)
    {
        string root = Path.Combine(dataDirectory, "files");
        var files = app.MapGroup("/api/files").RequireAuthorization();
        files.MapGet("", (ClaimsPrincipal user) => ListFiles(root, user));
    }

    private static IResult ListFiles(string root, ClaimsPrincipal user)
    {
        if (!int.TryParse(user.FindFirst("sub")?.Value, out int id) || id <= 0)
            return Results.Unauthorized();

        var directory = Directory.CreateDirectory(Path.Combine(root, id.ToString()));
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            return Results.Forbid();

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = false
        };
        var entries = directory.EnumerateFiles("*", options).Select(file =>
        {
            string path = Path.GetRelativePath(directory.FullName, file.FullName);
            return new FileEntry("/" + path.Replace(Path.DirectorySeparatorChar, '/'), file.Length);
        });
        return Results.Ok(entries);
    }
}
