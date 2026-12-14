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
        files.MapPost("", (ClaimsPrincipal user, string path, HttpRequest request, CancellationToken token) =>
            Upload(root, user, path, request.Body, token));
    }

    private static DirectoryInfo? UserDirectory(string root, ClaimsPrincipal user)
    {
        if (!int.TryParse(user.FindFirst("sub")?.Value, out int id) || id <= 0)
            return null;

        var directory = Directory.CreateDirectory(Path.Combine(root, id.ToString()));
        return directory.Attributes.HasFlag(FileAttributes.ReparsePoint) ? null : directory;
    }

    private static IResult ListFiles(string root, ClaimsPrincipal user)
    {
        var directory = UserDirectory(root, user);
        if (directory is null) return Results.Forbid();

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

    private static async Task<IResult> Upload(string root, ClaimsPrincipal user, string path,
        Stream body, CancellationToken token)
    {
        var directory = UserDirectory(root, user);
        if (directory is null) return Results.Forbid();
        if (!path.StartsWith('/')) return Results.BadRequest();

        var parts = path[1..].Split('/');
        if (parts.Any(part => string.IsNullOrWhiteSpace(part) || part.EndsWith('.') || part.EndsWith(' ')
            || part.Contains('\\') || part.Contains(':') || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
            return Results.BadRequest();

        string target = directory.FullName;
        string temporary = Path.Combine(root, Path.GetRandomFileName());
        bool created = false;
        try
        {
            foreach (var part in parts)
            {
                target = Path.Combine(target, part);
                if (File.Exists(target)) return Results.Conflict();
                if (Directory.Exists(target) && File.GetAttributes(target).HasFlag(FileAttributes.ReparsePoint))
                    return Results.Forbid();
            }
            if (Directory.Exists(target)) return Results.Conflict();
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 81920, useAsync: true))
            {
                created = true;
                await body.CopyToAsync(output, token);
            }

            File.Move(temporary, target);
            return Results.Created();
        }
        catch (PathTooLongException)
        {
            return Results.BadRequest();
        }
        catch (IOException) when (File.Exists(target) || Directory.Exists(target))
        {
            return Results.Conflict();
        }
        finally
        {
            if (created) File.Delete(temporary);
        }
    }
}
