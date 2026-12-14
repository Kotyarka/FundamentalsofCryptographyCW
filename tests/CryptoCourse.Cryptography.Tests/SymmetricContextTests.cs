using Xunit;
using CryptographicException = System.Security.Cryptography.CryptographicException;

namespace CryptoCourse.Cryptography.Tests;

public class SymmetricContextTests
{
    [Fact]
    public async Task ContextInstallsKeyBeforeFirstBlock()
    {
        var cipher = new RC6();
        var block = new byte[16];
        Assert.Throws<InvalidOperationException>(() => cipher.EncryptBlock(block, block));
        Assert.Throws<InvalidOperationException>(() => cipher.DecryptBlock(block, block));

        var context = new SymmetricContext(cipher, new byte[16], CipherMode.ECB, PaddingMode.Zeros);
        var encrypted = await context.EncryptAsync(block);
        Assert.Equal("8FC3A53656B1F778C129DF4E9848A41E", Convert.ToHexString(encrypted));
        Assert.Equal(block, await context.DecryptAsync(encrypted, originalLength: block.Length));
    }

    public static TheoryData<string, CipherMode, PaddingMode> Configurations
    {
        get
        {
            var data = new TheoryData<string, CipherMode, PaddingMode>();
            foreach (var mode in Enum.GetValues<CipherMode>())
                foreach (var padding in Enum.GetValues<PaddingMode>())
                {
                    data.Add(nameof(RC6), mode, padding);
                    data.Add(nameof(Camellia), mode, padding);
                }
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Configurations))]
    public async Task RoundTripPreservesAllBytes(string algorithm, CipherMode mode, PaddingMode padding)
    {
        ISymmetricCipher CreateCipher() => algorithm == nameof(RC6) ? new RC6() : new Camellia();
        var key = new byte[16];
        var iv = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var sender = new SymmetricContext(CreateCipher(), key, mode, padding, iv);
        var receiver = new SymmetricContext(CreateCipher(), key, mode, padding, iv,
            mode == CipherMode.RandomDelta ? sender.Delta : null);

        foreach (int length in new[] { 0, 1, 15, 16, 17, 32, 65535, 65536, 65537 })
        {
            var data = new byte[length];
            new Random(42).NextBytes(data);
            if (length > 0) data[^1] = 0;
            byte[] encrypted = await sender.EncryptAsync(data);
            int header = mode == CipherMode.RandomDelta ? 16 : 0;
            int extra = padding == PaddingMode.Zeros ? 15 : 16;
            Assert.Equal(header + (length + extra) / 16 * 16, encrypted.Length);
            var restored = await receiver.DecryptAsync(encrypted, padding == PaddingMode.Zeros ? length : null);
            Assert.Equal(data, restored);
        }
    }

    private sealed class IncrementCipher : ISymmetricCipher
    {
        public int BlockSize => 1;
        public void SetKey(byte[] key) { }
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            output[0] = unchecked((byte)(input[0] + 1));
        public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            output[0] = unchecked((byte)(input[0] - 1));
    }

    [Theory]
    [InlineData(CipherMode.ECB, "0406")]
    [InlineData(CipherMode.CBC, "0A10")]
    [InlineData(CipherMode.PCBC, "0A0D")]
    [InlineData(CipherMode.CFB, "080C")]
    [InlineData(CipherMode.OFB, "0809")]
    [InlineData(CipherMode.CTR, "0809")]
    [InlineData(CipherMode.RandomDelta, "0B0F16")]
    public async Task KnownChainingValues(CipherMode mode, string expected)
    {
        var context = new SymmetricContext(new IncrementCipher(), [], mode, PaddingMode.Zeros,
            [10], mode == CipherMode.RandomDelta ? new byte[] { 3 } : null);
        Assert.Equal(expected, Convert.ToHexString(await context.EncryptAsync([3, 5])));
    }

    [Fact]
    public async Task CounterCarriesAcrossBytesAndWraps()
    {
        ISymmetricCipher cipher = new RC6(wordSize: 16);
        var iv = Enumerable.Repeat((byte)255, 8).ToArray();
        var context = new SymmetricContext(cipher, new byte[16], CipherMode.CTR, PaddingMode.Zeros, iv);
        var result = await context.EncryptAsync(new byte[16]);
        Assert.Equal(cipher.Encrypt(iv), result[..8]);
        Assert.Equal(cipher.Encrypt(new byte[8]), result[8..]);
    }

    [Fact]
    public async Task RejectsInvalidParametersAndCorruptedPadding()
    {
        var cipher = new RC6();
        Assert.Throws<ArgumentException>(() => new SymmetricContext(cipher, new byte[16], CipherMode.CBC, PaddingMode.PKCS7));
        Assert.Throws<ArgumentException>(() => new SymmetricContext(cipher, new byte[16], CipherMode.RandomDelta,
            PaddingMode.Zeros, new byte[16], new byte[16]));
        var context = new SymmetricContext(cipher, new byte[16], CipherMode.CBC, PaddingMode.PKCS7, new byte[16]);
        await Assert.ThrowsAsync<CryptographicException>(() => context.DecryptAsync(new byte[15]));
        var encrypted = await context.EncryptAsync(new byte[16]);
        encrypted[0] ^= 1;
        await Assert.ThrowsAsync<CryptographicException>(() => context.DecryptAsync(encrypted));
    }

    private sealed class ShortReads(byte[] bytes) : MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 7)], token);
    }

    [Fact]
    public async Task FileRoundTripDoesNotOverwriteExistingFiles()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            string input = Path.Combine(directory.FullName, "input.bin");
            string encrypted = Path.Combine(directory.FullName, "encrypted.bin");
            string output = Path.Combine(directory.FullName, "output.bin");
            var bytes = new byte[150001];
            new Random(28).NextBytes(bytes);
            await File.WriteAllBytesAsync(input, bytes);
            var context = new SymmetricContext(new RC6(), new byte[16], CipherMode.CTR,
                PaddingMode.PKCS7, new byte[16]);
            await context.EncryptAsync(input, encrypted);
            await context.DecryptAsync(encrypted, output);
            Assert.Equal(bytes, await File.ReadAllBytesAsync(output));
            await Assert.ThrowsAsync<IOException>(() => context.EncryptAsync(input, output));
            Assert.Equal(bytes, await File.ReadAllBytesAsync(output));
            Assert.Empty(directory.GetFiles("*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task ShortReadsDoNotSplitTheMessage()
    {
        var context = new SymmetricContext(new RC6(), new byte[16], CipherMode.PCBC,
            PaddingMode.AnsiX923, new byte[16]);
        var data = new byte[100003];
        new Random(55).NextBytes(data);
        using var source = new ShortReads(data);
        using var encrypted = new MemoryStream();
        await context.EncryptAsync(source, encrypted);
        using var input = new ShortReads(encrypted.ToArray());
        using var output = new MemoryStream();
        await context.DecryptAsync(input, output);
        Assert.Equal(data, output.ToArray());
    }
}
