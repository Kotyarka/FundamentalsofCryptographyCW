using CryptoCourse.Client.Services;
using Xunit;

namespace CryptoCourse.Cryptography.Tests;

public class FileEncryptionServiceTests
{
    [Fact]
    public async Task DefaultsUseRc6CbcPkcs7WithFreshIv()
    {
        var key = new byte[16];
        var service = new FileEncryptionService(key);
        using var encrypted = new MemoryStream();
        var first = await service.EncryptAsync(Stream.Null, encrypted);
        using var empty = new MemoryStream();
        var second = await service.EncryptAsync(empty, Stream.Null);

        Assert.NotNull(first.IV);
        Assert.NotEqual(first.IV, second.IV);
        var expected = new SymmetricContext(new RC6(), key, CipherMode.CBC, PaddingMode.PKCS7, first.IV);
        Assert.Equal(await expected.EncryptAsync(Array.Empty<byte>()), encrypted.ToArray());
    }

    [Theory]
    [MemberData(nameof(SymmetricContextTests.Configurations), MemberType = typeof(SymmetricContextTests))]
    public async Task NewServiceRestoresFile(string algorithm, CipherMode mode, PaddingMode padding)
    {
        ISymmetricCipher CreateCipher() => algorithm == nameof(RC6) ? new RC6() : new Camellia();
        var key = new byte[16];
        using var input = new MemoryStream([1, 2, 3, 0, 0]);
        using var encrypted = new MemoryStream();
        using var restored = new MemoryStream();
        var sender = new FileEncryptionService(key, CreateCipher(), mode, padding);
        var (iv, delta, length) = await sender.EncryptAsync(input, encrypted);

        encrypted.Position = 0;
        var receiver = new FileEncryptionService(key, CreateCipher(), mode, padding, iv, delta);
        await receiver.DecryptAsync(encrypted, restored, length);
        Assert.Equal(input.ToArray(), restored.ToArray());
    }
}
