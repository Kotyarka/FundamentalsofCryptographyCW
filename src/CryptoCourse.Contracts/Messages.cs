namespace CryptoCourse.Contracts;

public sealed record Credentials(string Login, string Password)
{
    public override string ToString() => nameof(Credentials);
}

public sealed record LoginResponse(string Token)
{
    public override string ToString() => nameof(LoginResponse);
}

public sealed record FileEntry(string Path, long Size);
