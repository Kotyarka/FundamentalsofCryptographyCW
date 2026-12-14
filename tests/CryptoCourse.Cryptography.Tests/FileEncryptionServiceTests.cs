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
        using var second = new MemoryStream();
        await service.EncryptAsync(Stream.Null, encrypted);
        await service.EncryptAsync(Stream.Null, second);

        var file = encrypted.ToArray();
        Assert.Equal(32, file.Length);
        Assert.NotEqual(file[..16], second.ToArray()[..16]);
        var expected = new SymmetricContext(new RC6(), key, CipherMode.CBC, PaddingMode.PKCS7, file[..16]);
        Assert.Equal(await expected.EncryptAsync(Array.Empty<byte>()), file[16..]);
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
        await sender.EncryptAsync(input, encrypted);

        encrypted.Position = 0;
        var receiver = new FileEncryptionService(key, CreateCipher(), mode, padding);
        await receiver.DecryptAsync(encrypted, restored);
        Assert.Equal(input.ToArray(), restored.ToArray());
    }

    [Fact]
    public async Task RandomDeltaZerosWritesOnlyRequiredParametersBeforeCiphertext()
    {
        var iv = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var delta = new byte[16];
        delta[^1] = 3;
        var service = new FileEncryptionService(new byte[16], new Camellia(), CipherMode.RandomDelta,
            PaddingMode.Zeros, iv, delta);
        using var input = new MemoryStream([9, 1, 0, 0]) { Position = 1 };
        using var output = new MemoryStream();
        await service.EncryptAsync(input, output);
        var file = output.ToArray();
        Assert.Equal(iv, file[..16]);
        Assert.Equal(delta, file[16..32]);
        Assert.Equal(new byte[] { 3, 0, 0, 0, 0, 0, 0, 0 }, file[32..40]);
        Assert.Equal(40 + 16 + 16, file.Length);
    }

    [Theory]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 15)]
    [InlineData(CipherMode.RandomDelta, PaddingMode.PKCS7, 31)]
    [InlineData(CipherMode.ECB, PaddingMode.Zeros, 7)]
    public async Task TruncatedParametersAreRejected(CipherMode mode, PaddingMode padding, int size)
    {
        var service = new FileEncryptionService(new byte[16], mode: mode, padding: padding);
        using var input = new MemoryStream(new byte[size]);
        await Assert.ThrowsAsync<EndOfStreamException>(() => service.DecryptAsync(input, Stream.Null));
    }

    [Fact]
    public async Task EmptyEcbZerosFileContainsOnlyLength()
    {
        var service = new FileEncryptionService(new byte[16], mode: CipherMode.ECB, padding: PaddingMode.Zeros);
        using var encrypted = new MemoryStream();
        await service.EncryptAsync(Stream.Null, encrypted);
        Assert.Equal(new byte[8], encrypted.ToArray());
        encrypted.Position = 0;
        using var restored = new MemoryStream();
        await service.DecryptAsync(encrypted, restored);
        Assert.Equal(0, restored.Length);
    }
}
