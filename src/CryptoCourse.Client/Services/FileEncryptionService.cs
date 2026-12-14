using System.Buffers.Binary;
using CryptoCourse.Cryptography;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace CryptoCourse.Client.Services;

public sealed class FileEncryptionService(byte[] key, ISymmetricCipher? cipher = null,
    CipherMode mode = CipherMode.CBC, PaddingMode padding = PaddingMode.PKCS7,
    byte[]? iv = null, byte[]? delta = null)
{
    private readonly ISymmetricCipher _cipher = cipher ?? new RC6();
    private readonly byte[] _key = key.ToArray();

    public async Task EncryptAsync(Stream input, Stream output, CancellationToken token = default)
    {
        if (ReferenceEquals(input, output))
            throw new ArgumentException("Входной и выходной потоки должны различаться.");
        if (padding == PaddingMode.Zeros && !input.CanSeek)
            throw new NotSupportedException("Для Zeros нужна известная длина исходного файла.");

        var vector = mode == CipherMode.ECB ? null : iv ?? RandomNumberGenerator.GetBytes(_cipher.BlockSize);
        var context = new SymmetricContext(_cipher, _key, mode, padding, vector, delta);
        if (vector != null)
            await output.WriteAsync(vector, token);
        if (mode == CipherMode.RandomDelta)
            await output.WriteAsync(context.Delta, token);
        if (padding == PaddingMode.Zeros)
        {
            var length = new byte[sizeof(long)];
            BinaryPrimitives.WriteInt64LittleEndian(length, input.Length - input.Position);
            await output.WriteAsync(length, token);
        }
        await context.EncryptAsync(input, output, token);
    }

    public async Task DecryptAsync(Stream input, Stream output, CancellationToken token = default)
    {
        if (ReferenceEquals(input, output))
            throw new ArgumentException("Входной и выходной потоки должны различаться.");

        var vector = mode == CipherMode.ECB ? null : new byte[_cipher.BlockSize];
        var step = mode == CipherMode.RandomDelta ? new byte[_cipher.BlockSize] : null;
        if (vector != null)
            await input.ReadExactlyAsync(vector, token);
        if (step != null)
            await input.ReadExactlyAsync(step, token);
        long? originalLength = null;
        if (padding == PaddingMode.Zeros)
        {
            var length = new byte[sizeof(long)];
            await input.ReadExactlyAsync(length, token);
            originalLength = BinaryPrimitives.ReadInt64LittleEndian(length);
            if (originalLength < 0)
                throw new InvalidDataException("Некорректная исходная длина файла.");
        }

        var context = new SymmetricContext(_cipher, _key, mode, padding, vector, step);
        await context.DecryptAsync(input, output, originalLength, token);
    }
}
