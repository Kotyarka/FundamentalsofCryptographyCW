using System.Security.Cryptography;

namespace CryptoCourse.Cryptography;

public enum PaddingMode { Zeros, AnsiX923, PKCS7, Iso10126 }

internal static class Padding
{
    public static int Add(Span<byte> buffer, int length, int size, PaddingMode mode)
    {
        int count = size - length % size;
        if (mode == PaddingMode.Zeros && count == size)
            return length;

        var tail = buffer.Slice(length, count);
        switch (mode)
        {
            case PaddingMode.Zeros:
                tail.Clear();
                break;
            case PaddingMode.AnsiX923:
                tail.Clear();
                tail[^1] = (byte)count;
                break;
            case PaddingMode.PKCS7:
                tail.Fill((byte)count);
                break;
            case PaddingMode.Iso10126:
                RandomNumberGenerator.Fill(tail[..^1]);
                tail[^1] = (byte)count;
                break;
        }
        return length + count;
    }

    public static int Remove(ReadOnlySpan<byte> data, int size, PaddingMode mode, long? remaining)
    {
        if (mode == PaddingMode.Zeros)
        {
            if (remaining is null)
                return data.TrimEnd((byte)0).Length;

            long length = remaining.Value;
            if (length < 0 || length > data.Length || data.Length - length >= size ||
                data[(int)length..].ContainsAnyExcept((byte)0))
                throw new CryptographicException("Неверная исходная длина для Zeros.");
            return (int)length;
        }

        if (data.IsEmpty || data[^1] == 0 || data[^1] > size)
            throw new CryptographicException("Некорректная длина дополнения.");

        byte count = data[^1];
        var tail = data[^count..^1];
        if (mode == PaddingMode.PKCS7 && tail.ContainsAnyExcept(count) ||
            mode == PaddingMode.AnsiX923 && tail.ContainsAnyExcept((byte)0))
            throw new CryptographicException("Некорректное дополнение.");

        return data.Length - count;
    }
}
