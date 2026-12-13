using System.Buffers.Binary;
using System.Numerics;

namespace CryptoCourse.Cryptography;

public sealed class RC6 : ISymmetricCipher
{
    public int WordSize { get; }
    public int Rounds { get; }
    public int KeySize => _key?.Length ?? 0;
    public int BlockSize => 4 * WordBytes;
    private int WordBytes => WordSize / 8;

    public ReadOnlySpan<ulong> RoundKeys => _s;
    private readonly IKeyExpansion<ulong[]> _expansion;
    private byte[]? _key;
    private ulong[] _s = [];
    private readonly ulong _mask;
    private readonly int _logW;

    public RC6(ReadOnlySpan<byte> key, int wordSize = 32, int rounds = 20)
        : this(wordSize, rounds) => InstallKey(key);

    public RC6(int wordSize = 32, int rounds = 20)
    {
        _expansion = new RC6KeyExpansion(wordSize, rounds);
        WordSize = wordSize;
        Rounds = rounds;
        _mask = ulong.MaxValue >> (64 - wordSize);
        _logW = BitOperations.Log2((uint)wordSize);
    }

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        InstallKey(key);
    }

    private void InstallKey(ReadOnlySpan<byte> key)
    {
        _s = _expansion.Expand(key);
        _key = key.ToArray();
    }

    private ulong RotateLeft(ulong x, int shift) => RC6Word.RotateLeft(x, shift, WordSize, _mask);

    private ulong RotateRight(ulong x, int shift) => RotateLeft(x, unchecked(-shift));

    private ulong Mix(ulong x) => RotateLeft(unchecked(x * (2 * x + 1)), _logW);

    public void Encryption(ref ulong A, ref ulong B, ref ulong C, ref ulong D,
        int? r = null, ReadOnlySpan<ulong> S = default)
    {
        int rounds = r ?? Rounds;
        S = ResolveKeys(rounds, S);
        unchecked
        {
            B = (B + S[0]) & _mask;
            D = (D + S[1]) & _mask;
            for (int i = 1; i <= rounds; i++)
            {
                ulong t = Mix(B);
                ulong u = Mix(D);
                A = (RotateLeft(A ^ t, (int)u) + S[2 * i]) & _mask;
                C = (RotateLeft(C ^ u, (int)t) + S[2 * i + 1]) & _mask;
                (A, B, C, D) = (B, C, D, A);
            }
            A = (A + S[2 * rounds + 2]) & _mask;
            C = (C + S[2 * rounds + 3]) & _mask;
        }
    }

    public void Decryption(ref ulong A, ref ulong B, ref ulong C, ref ulong D,
        int? r = null, ReadOnlySpan<ulong> S = default)
    {
        int rounds = r ?? Rounds;
        S = ResolveKeys(rounds, S);
        unchecked
        {
            C = (C - S[2 * rounds + 3]) & _mask;
            A = (A - S[2 * rounds + 2]) & _mask;
            for (int i = rounds; i >= 1; i--)
            {
                (A, B, C, D) = (D, A, B, C);
                ulong u = Mix(D);
                ulong t = Mix(B);
                C = RotateRight(C - S[2 * i + 1], (int)t) ^ u;
                A = RotateRight(A - S[2 * i], (int)u) ^ t;
            }
            D = (D - S[1]) & _mask;
            B = (B - S[0]) & _mask;
        }
    }

    private ReadOnlySpan<ulong> ResolveKeys(int rounds, ReadOnlySpan<ulong> keys)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(rounds);
        if (keys.IsEmpty)
        {
            if (_key is null)
                throw new InvalidOperationException("Сначала установите ключ RC6 через SetKey или SymmetricContext.");
            if (rounds == Rounds)
                return _s;
            return new RC6KeyExpansion(WordSize, rounds).Expand(_key);
        }

        if (keys.Length != 2L * rounds + 4)
            throw new ArgumentException("Для r раундов нужно 2r + 4 слова S.", nameof(keys));
        return keys;
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var (a, b, c, d) = ReadBlock(input, output);
        Encryption(ref a, ref b, ref c, ref d);
        WriteBlock(output, a, b, c, d);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var (a, b, c, d) = ReadBlock(input, output);
        Decryption(ref a, ref b, ref c, ref d);
        WriteBlock(output, a, b, c, d);
    }

    private (ulong, ulong, ulong, ulong) ReadBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSize)
            throw new ArgumentException($"Входной блок должен содержать {BlockSize} байт.", nameof(input));
        if (output.Length < BlockSize)
            throw new ArgumentException($"Для результата нужно минимум {BlockSize} байт.", nameof(output));

        int n = WordBytes;
        return (ReadWord(input), ReadWord(input[n..]), ReadWord(input[(2 * n)..]), ReadWord(input[(3 * n)..]));
    }

    private ulong ReadWord(ReadOnlySpan<byte> bytes) =>
        WordSize switch
        {
            16 => BinaryPrimitives.ReadUInt16LittleEndian(bytes),
            32 => BinaryPrimitives.ReadUInt32LittleEndian(bytes),
            _ => BinaryPrimitives.ReadUInt64LittleEndian(bytes)
        };

    private void WriteBlock(Span<byte> output, ulong a, ulong b, ulong c, ulong d)
    {
        int n = WordBytes;
        WriteWord(output, a);
        WriteWord(output[n..], b);
        WriteWord(output[(2 * n)..], c);
        WriteWord(output[(3 * n)..], d);
    }

    private void WriteWord(Span<byte> bytes, ulong value)
    {
        for (int i = 0; i < WordBytes; i++)
            bytes[i] = unchecked((byte)(value >> (8 * i)));
    }
}

internal static class RC6Word
{
    internal static ulong RotateLeft(ulong x, int shift, int width, ulong mask)
    {
        x &= mask;
        shift &= width - 1;
        return ((x << shift) | (x >> (width - shift))) & mask;
    }
}

public sealed class RC6KeyExpansion : IKeyExpansion<ulong[]>
{
    private int WordSize { get; }
    private int Rounds { get; }
    private int WordBytes => WordSize / 8;
    private readonly ulong _mask;

    public RC6KeyExpansion(int wordSize = 32, int rounds = 20)
    {
        if (wordSize is not (16 or 32 or 64))
            throw new ArgumentOutOfRangeException(nameof(wordSize), "Размер слова — 16, 32 или 64 бита.");
        ArgumentOutOfRangeException.ThrowIfNegative(rounds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(rounds, (Array.MaxLength - 4) / 2);
        WordSize = wordSize;
        Rounds = rounds;
        _mask = ulong.MaxValue >> (64 - wordSize);
    }

    public ulong[] Expand(ReadOnlySpan<byte> key)
    {
        if (key.Length > 255)
            throw new ArgumentException("Ключ RC6 не может превышать 255 байт.", nameof(key));

        var (p, q) = WordSize switch
        {
            16 => (0xB7E1UL, 0x9E37UL),
            32 => (0xB7E15163UL, 0x9E3779B9UL),
            64 => (0xB7E151628AED2A6BUL, 0x9E3779B97F4A7C15UL),
            _ => throw new ArgumentOutOfRangeException(nameof(WordSize), "Размер слова — 16, 32 или 64 бита.")
        };

        var schedule = new ulong[2 * Rounds + 4];
        int count = Math.Max(1, (key.Length + WordBytes - 1) / WordBytes);
        Span<ulong> words = stackalloc ulong[count];
        words.Clear();
        for (int k = 0; k < key.Length; k++)
            words[k / WordBytes] |= (ulong)key[k] << (8 * (k % WordBytes));

        unchecked
        {
            schedule[0] = p;
            for (int k = 1; k < schedule.Length; k++)
                schedule[k] = (schedule[k - 1] + q) & _mask;

            ulong a = 0, b = 0;
            int i = 0, j = 0;
            long steps = 3L * Math.Max(schedule.Length, count);
            for (long k = 0; k < steps; k++)
            {
                a = schedule[i] = RotateLeft(schedule[i] + a + b, 3);
                b = words[j] = RotateLeft(words[j] + a + b, (int)(a + b));
                i = (i + 1) % schedule.Length;
                j = (j + 1) % count;
            }
        }
        return schedule;
    }

    private ulong RotateLeft(ulong x, int shift) => RC6Word.RotateLeft(x, shift, WordSize, _mask);
}
