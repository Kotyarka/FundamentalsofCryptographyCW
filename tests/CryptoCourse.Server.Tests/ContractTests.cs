using System.Text.Json;
using CryptoCourse.Contracts;
using Xunit;

namespace CryptoCourse.Server.Tests;

public class ContractTests
{
    [Fact]
    public void FileListContainsPathAndSizeInBytes()
    {
        const long size = 1L << 32;
        var file = new FileEntry("/a.bin", size);
        var json = JsonSerializer.Serialize(new[] { file }, JsonSerializerOptions.Web);
        using var document = JsonDocument.Parse(json);
        var entry = document.RootElement[0];
        Assert.Equal(file.Path, entry.GetProperty("path").GetString());
        Assert.Equal(size, entry.GetProperty("size").GetInt64());
    }
}
