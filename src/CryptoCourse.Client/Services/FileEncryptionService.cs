using CryptoCourse.Cryptography;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;

namespace CryptoCourse.Client.Services;

public sealed class FileEncryptionService(byte[] key, ISymmetricCipher? cipher = null,
    CipherMode mode = CipherMode.CBC, PaddingMode padding = PaddingMode.PKCS7,
    byte[]? iv = null, byte[]? delta = null)
{
    private readonly ISymmetricCipher _cipher = cipher ?? new RC6();
    private readonly byte[] _key = key.ToArray();

    public async Task<(byte[]? IV, byte[]? Delta, long? OriginalLength)> EncryptAsync(
        Stream input, Stream output, CancellationToken token = default)
    {
        long? length = padding == PaddingMode.Zeros ? input.Length - input.Position : null;
        var vector = mode == CipherMode.ECB ? null : iv ?? RandomNumberGenerator.GetBytes(_cipher.BlockSize);
        var context = new SymmetricContext(_cipher, _key, mode, padding, vector, delta);
        await context.EncryptAsync(input, output, token);
        return (vector, mode == CipherMode.RandomDelta ? context.Delta : null, length);
    }

    public Task DecryptAsync(Stream input, Stream output, long? originalLength = null,
        CancellationToken token = default)
    {
        if (mode == CipherMode.RandomDelta && delta is null)
            throw new ArgumentException("Для расшифрования RandomDelta нужен исходный шаг.", nameof(delta));
        if (padding == PaddingMode.Zeros && originalLength is null)
            throw new ArgumentException("Для Zeros нужна исходная длина файла.", nameof(originalLength));

        var context = new SymmetricContext(_cipher, _key, mode, padding, iv, delta);
        return context.DecryptAsync(input, output, originalLength, token);
    }
}
