using System.Security.Cryptography;

namespace CryptoCourse.Cryptography;

public enum CipherMode { ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta }

public sealed class SymmetricContext
{
    private readonly ISymmetricCipher _cipher;
    private readonly CipherMode _mode;
    private readonly PaddingMode _padding;
    private readonly byte[] _iv;
    private readonly byte[] _step;
    private int Size => _cipher.BlockSize;

    public byte[] Delta => (byte[])_step.Clone();

    public SymmetricContext(ISymmetricCipher cipher, byte[] key, CipherMode mode, PaddingMode padding,
        byte[]? iv = null, byte[]? delta = null)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);
        _cipher = cipher;
        if (Size is < 1 or > 255)
            throw new ArgumentException("Размер блока должен быть от 1 до 255 байт.", nameof(cipher));
        if (!Enum.IsDefined(mode) || !Enum.IsDefined(padding))
            throw new ArgumentException("Неизвестный режим или дополнение.");
        if (mode != CipherMode.ECB && iv?.Length != Size)
            throw new ArgumentException($"Для {mode} нужен IV длиной {Size} байт.", nameof(iv));
        if (delta != null && (mode != CipherMode.RandomDelta || delta.Length != Size || (delta[^1] & 1) == 0))
            throw new ArgumentException("Для RandomDelta нужен нечётный шаг длиной в блок.", nameof(delta));

        _mode = mode;
        _padding = padding;
        _iv = mode == CipherMode.ECB ? new byte[Size] : (byte[])iv!.Clone();
        _step = new byte[Size];
        _step[^1] = 1;
        if (mode == CipherMode.RandomDelta)
        {
            _step = delta?.ToArray() ?? RandomNumberGenerator.GetBytes(Size);
            _step[^1] |= 1;
        }
        _cipher.SetKey(key);
    }

    public Task<byte[]> EncryptAsync(byte[] data) => TransformArrayAsync(data, false, null);

    public Task<byte[]> DecryptAsync(byte[] data, long? originalLength = null) =>
        TransformArrayAsync(data, true, originalLength);

    private Task<byte[]> TransformArrayAsync(byte[] data, bool decrypt, long? originalLength) => Task.Run(async () =>
    {
        using var input = new MemoryStream(data, writable: false);
        using var output = new MemoryStream();
        await TransformAsync(input, output, decrypt, originalLength, default);
        return output.ToArray();
    });

    public Task EncryptAsync(string inputPath, string outputPath, CancellationToken token = default) =>
        TransformFileAsync(inputPath, outputPath, false, null, token);

    public Task DecryptAsync(string inputPath, string outputPath, long? originalLength = null,
        CancellationToken token = default) => TransformFileAsync(inputPath, outputPath, true, originalLength, token);

    private async Task TransformFileAsync(string inputPath, string outputPath, bool decrypt,
        long? originalLength, CancellationToken token)
    {
        await using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, true);
        string temporary = outputPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, true);
        try
        {
            await using (output)
                await TransformAsync(input, output, decrypt, originalLength, token);
            File.Move(temporary, outputPath);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }

    public Task EncryptAsync(Stream input, Stream output, CancellationToken token = default) =>
        TransformAsync(input, output, false, null, token);

    public Task DecryptAsync(Stream input, Stream output, long? originalLength = null,
        CancellationToken token = default) => TransformAsync(input, output, true, originalLength, token);

    private async Task TransformAsync(Stream input, Stream output, bool decrypt,
        long? originalLength, CancellationToken token)
    {
        if (ReferenceEquals(input, output))
            throw new ArgumentException("Входной и выходной потоки должны различаться.");
        if (originalLength.HasValue && (_padding != PaddingMode.Zeros || originalLength < 0))
            throw new ArgumentException("Исходная длина применяется только для Zeros.", nameof(originalLength));

        var state = (byte[])_iv.Clone();
        if (_mode == CipherMode.RandomDelta)
        {
            byte[] header = _cipher.Encrypt(_iv);
            if (decrypt)
            {
                var received = new byte[Size];
                await input.ReadExactlyAsync(received, token);
                if (!received.AsSpan().SequenceEqual(header))
                    throw new CryptographicException("Неверный заголовок RandomDelta.");
            }
            else
                await output.WriteAsync(header, token);
        }

        int capacity = 65536 / Size * Size;
        if (input is MemoryStream && input.Length < capacity)
            capacity = ((int)input.Length / Size + 1) * Size;
        var source = new byte[capacity + Size];
        var result = new byte[source.Length];
        int carry = 0;
        long written = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            int requested = capacity + 1 - carry;
            int read = await input.ReadAtLeastAsync(source.AsMemory(carry, requested), requested,
                throwOnEndOfStream: false, cancellationToken: token);
            bool last = read < requested;
            int length = last ? carry + read : capacity;
            if (decrypt && length % Size != 0)
                throw new CryptographicException("Шифротекст должен состоять из полных блоков.");
            if (!decrypt && last)
                length = Padding.Add(source, length, Size, _padding);

            TransformBlocks(source, result, length, state, decrypt);
            if (decrypt && last)
                length = Padding.Remove(result.AsSpan(0, length), Size, _padding, originalLength - written);

            await output.WriteAsync(result.AsMemory(0, length), token);
            if (last)
                return;
            written += length;
            source[0] = source[capacity];
            carry = 1;
        }
    }

    private void TransformBlocks(byte[] source, byte[] result, int length, byte[] state, bool decrypt)
    {
        bool independent = _mode is CipherMode.ECB or CipherMode.CTR or CipherMode.RandomDelta ||
                           decrypt && _mode is CipherMode.CBC or CipherMode.CFB;
        int blocks = length / Size;
        if (!independent || blocks < 256 || Environment.ProcessorCount == 1)
        {
            TransformRange(source.AsSpan(0, length), result, state, decrypt);
            return;
        }

        int parts = Math.Min(Environment.ProcessorCount, blocks / 128);
        Parallel.For(0, parts, part =>
        {
            int start = blocks * part / parts * Size;
            int end = blocks * (part + 1) / parts * Size;
            var local = (byte[])state.Clone();
            Advance(local, source, start);
            TransformRange(source.AsSpan(start, end - start), result.AsSpan(start), local, decrypt);
        });
        Advance(state, source, length);
    }

    private void Advance(Span<byte> state, ReadOnlySpan<byte> source, int bytes)
    {
        if (bytes == 0) return;
        if (_mode is CipherMode.CBC or CipherMode.CFB)
            source.Slice(bytes - Size, Size).CopyTo(state);
        else if (_mode is CipherMode.CTR or CipherMode.RandomDelta)
            Increment(state, bytes / Size);
    }

    private void TransformRange(ReadOnlySpan<byte> source, Span<byte> result, Span<byte> state, bool decrypt)
    {
        Span<byte> temp = stackalloc byte[Size];
        for (int offset = 0; offset < source.Length; offset += Size)
        {
            var input = source.Slice(offset, Size);
            var output = result.Slice(offset, Size);
            switch (_mode)
            {
                case CipherMode.ECB:
                    if (decrypt) _cipher.DecryptBlock(input, output);
                    else _cipher.EncryptBlock(input, output);
                    break;

                case CipherMode.CBC:
                case CipherMode.PCBC:
                case CipherMode.RandomDelta:
                    if (_mode == CipherMode.RandomDelta)
                        Increment(state, 1);
                    if (decrypt)
                    {
                        _cipher.DecryptBlock(input, temp);
                        Xor(temp, state, output);
                    }
                    else
                    {
                        Xor(input, state, temp);
                        _cipher.EncryptBlock(temp, output);
                    }
                    if (_mode == CipherMode.PCBC)
                        Xor(input, output, state);
                    else if (_mode == CipherMode.CBC)
                    {
                        if (decrypt) input.CopyTo(state);
                        else output.CopyTo(state);
                    }
                    break;

                case CipherMode.CFB:
                case CipherMode.OFB:
                case CipherMode.CTR:
                    _cipher.EncryptBlock(state, temp);
                    Xor(input, temp, output);
                    if (_mode == CipherMode.CTR) Increment(state, 1);
                    else if (_mode == CipherMode.OFB) temp.CopyTo(state);
                    else if (decrypt) input.CopyTo(state);
                    else output.CopyTo(state);
                    break;
            }
        }
    }

    private void Increment(Span<byte> counter, int blocks)
    {
        int carry = 0;
        for (int i = counter.Length - 1; i >= 0; i--)
        {
            int sum = counter[i] + _step[i] * blocks + carry;
            counter[i] = (byte)(sum & 255);
            carry = sum >> 8;
        }
    }

    private static void Xor(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> result)
    {
        for (int i = 0; i < a.Length; i++)
            result[i] = (byte)(a[i] ^ b[i]);
    }
}
