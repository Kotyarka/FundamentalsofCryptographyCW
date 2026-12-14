using System.Buffers.Binary;
using System.Numerics;

namespace CryptoCourse.Cryptography;

public sealed class Camellia : ISymmetricCipher
{
    private readonly IKeyExpansion<CamelliaKeys> _expansion = new CamelliaKeyExpansion();
    private CamelliaKeys? _keys;

    public int BlockSize => 16;

    public Camellia() { }

    public Camellia(ReadOnlySpan<byte> key) => _keys = _expansion.Expand(key);

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _keys = _expansion.Expand(key);
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
        Transform(input, output, false);

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
        Transform(input, output, true);

    private void Transform(ReadOnlySpan<byte> input, Span<byte> output, bool decrypt)
    {
        if (input.Length != BlockSize)
            throw new ArgumentException("Для Camellia нужен блок из 16 байт.", nameof(input));
        if (output.Length < BlockSize)
            throw new ArgumentException("Для результата нужно минимум 16 байт.", nameof(output));

        var keys = _keys ?? throw new InvalidOperationException("Сначала установите ключ Camellia.");
        int pre = decrypt ? 2 : 0;
        int post = decrypt ? 0 : 2;
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(input) ^ keys.Kw[pre];
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(input[8..]) ^ keys.Kw[pre + 1];

        int step = decrypt ? -1 : 1;
        int k = decrypt ? keys.K.Length - 1 : 0;
        int kl = decrypt ? keys.Kl.Length - 1 : 0;
        for (int round = 1; round <= keys.K.Length; round++)
        {
            (left, right) = (right ^ F(left, keys.K[k]), left);
            k += step;
            if (round % 6 == 0 && round < keys.K.Length)
            {
                left = FL(left, keys.Kl[kl]);
                right = FLInverse(right, keys.Kl[kl + step]);
                kl += 2 * step;
            }
        }

        BinaryPrimitives.WriteUInt64BigEndian(output, right ^ keys.Kw[post]);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], left ^ keys.Kw[post + 1]);
    }

    private static ulong FL(ulong x, ulong key)
    {
        uint left = (uint)(x >> 32);
        uint right = unchecked((uint)x);
        right ^= BitOperations.RotateLeft(left & (uint)(key >> 32), 1);
        left ^= right | unchecked((uint)key);
        return ((ulong)left << 32) | right;
    }

    private static ulong FLInverse(ulong x, ulong key)
    {
        uint left = (uint)(x >> 32);
        uint right = unchecked((uint)x);
        left ^= right | unchecked((uint)key);
        right ^= BitOperations.RotateLeft(left & (uint)(key >> 32), 1);
        return ((ulong)left << 32) | right;
    }

    internal static ulong F(ulong x, ulong key)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, x ^ key);
        ulong z1 = S1[bytes[0]];
        ulong z2 = byte.RotateLeft(S1[bytes[1]], 1);
        ulong z3 = byte.RotateRight(S1[bytes[2]], 1);
        ulong z4 = S1[byte.RotateLeft(bytes[3], 1)];
        ulong z5 = byte.RotateLeft(S1[bytes[4]], 1);
        ulong z6 = byte.RotateRight(S1[bytes[5]], 1);
        ulong z7 = S1[byte.RotateLeft(bytes[6], 1)];
        ulong z8 = S1[bytes[7]];

        return ((z1 ^ z3 ^ z4 ^ z6 ^ z7 ^ z8) << 56)
             | ((z1 ^ z2 ^ z4 ^ z5 ^ z7 ^ z8) << 48)
             | ((z1 ^ z2 ^ z3 ^ z5 ^ z6 ^ z8) << 40)
             | ((z2 ^ z3 ^ z4 ^ z5 ^ z6 ^ z7) << 32)
             | ((z1 ^ z2 ^ z6 ^ z7 ^ z8) << 24)
             | ((z2 ^ z3 ^ z5 ^ z7 ^ z8) << 16)
             | ((z3 ^ z4 ^ z5 ^ z6 ^ z8) << 8)
             |  (z1 ^ z4 ^ z5 ^ z6 ^ z7);
    }

    private static ReadOnlySpan<byte> S1 =>
    [
        112, 130,  44, 236, 179,  39, 192, 229, 228, 133,  87,  53, 234,  12, 174,  65,
         35, 239, 107, 147,  69,  25, 165,  33, 237,  14,  79,  78,  29, 101, 146, 189,
        134, 184, 175, 143, 124, 235,  31, 206,  62,  48, 220,  95,  94, 197,  11,  26,
        166, 225,  57, 202, 213,  71,  93,  61, 217,   1,  90, 214,  81,  86, 108,  77,
        139,  13, 154, 102, 251, 204, 176,  45, 116,  18,  43,  32, 240, 177, 132, 153,
        223,  76, 203, 194,  52, 126, 118,   5, 109, 183, 169,  49, 209,  23,   4, 215,
         20,  88,  58,  97, 222,  27,  17,  28,  50,  15, 156,  22,  83,  24, 242,  34,
        254,  68, 207, 178, 195, 181, 122, 145,  36,   8, 232, 168,  96, 252, 105,  80,
        170, 208, 160, 125, 161, 137,  98, 151,  84,  91,  30, 149, 224, 255, 100, 210,
         16, 196,   0,  72, 163, 247, 117, 219, 138,   3, 230, 218,   9,  63, 221, 148,
        135,  92, 131,   2, 205,  74, 144,  51, 115, 103, 246, 243, 157, 127, 191, 226,
         82, 155, 216,  38, 200,  55, 198,  59, 129, 150, 111,  75,  19, 190,  99,  46,
        233, 121, 167, 140, 159, 110, 188, 142,  41, 245, 249, 182,  47, 253, 180,  89,
        120, 152,   6, 106, 231,  70, 113, 186, 212,  37, 171,  66, 136, 162, 141, 250,
        114,   7, 185,  85, 248, 238, 172,  10,  54,  73,  42, 104,  60,  56, 241, 164,
         64,  40, 211, 123, 187, 201,  67, 193,  21, 227, 173, 244, 119, 199, 128, 158
    ];
}

public sealed record CamelliaKeys(ulong[] Kw, ulong[] K, ulong[] Kl);

public sealed class CamelliaKeyExpansion : IKeyExpansion<CamelliaKeys>
{
    public CamelliaKeys Expand(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ Camellia должен содержать 16, 24 или 32 байта.", nameof(key));

        UInt128 kl = BinaryPrimitives.ReadUInt128BigEndian(key);
        UInt128 kr = 0;
        if (key.Length == 24)
        {
            ulong high = BinaryPrimitives.ReadUInt64BigEndian(key[16..]);
            kr = ((UInt128)high << 64) | ~high;
        }
        else if (key.Length == 32)
            kr = BinaryPrimitives.ReadUInt128BigEndian(key[16..]);

        UInt128 ka = TwoRounds(kl ^ kr, 0xA09E667F3BCC908B, 0xB67AE8584CAA73B2);
        ka = TwoRounds(ka ^ kl, 0xC6EF372FE94F82BE, 0x54FF53A5F1D36F1C);

        var kw = new ulong[4];
        var k = new ulong[key.Length == 16 ? 18 : 24];
        var layer = new ulong[key.Length == 16 ? 4 : 6];
        (kw[0], kw[1]) = Rotate(kl, 0);
        if (key.Length == 16)
        {
            (k[0], k[1]) = Rotate(ka, 0);
            (k[2], k[3]) = Rotate(kl, 15);
            (k[4], k[5]) = Rotate(ka, 15);
            (layer[0], layer[1]) = Rotate(ka, 30);
            (k[6], k[7]) = Rotate(kl, 45);
            (k[8], _) = Rotate(ka, 45);
            (_, k[9]) = Rotate(kl, 60);
            (k[10], k[11]) = Rotate(ka, 60);
            (layer[2], layer[3]) = Rotate(kl, 77);
            (k[12], k[13]) = Rotate(kl, 94);
            (k[14], k[15]) = Rotate(ka, 94);
            (k[16], k[17]) = Rotate(kl, 111);
            (kw[2], kw[3]) = Rotate(ka, 111);
        }
        else
        {
            UInt128 kb = TwoRounds(ka ^ kr, 0x10E527FADE682D1D, 0xB05688C2B3E6C1FD);
            (k[0], k[1]) = Rotate(kb, 0);
            (k[2], k[3]) = Rotate(kr, 15);
            (k[4], k[5]) = Rotate(ka, 15);
            (layer[0], layer[1]) = Rotate(kr, 30);
            (k[6], k[7]) = Rotate(kb, 30);
            (k[8], k[9]) = Rotate(kl, 45);
            (k[10], k[11]) = Rotate(ka, 45);
            (layer[2], layer[3]) = Rotate(kl, 60);
            (k[12], k[13]) = Rotate(kr, 60);
            (k[14], k[15]) = Rotate(kb, 60);
            (k[16], k[17]) = Rotate(kl, 77);
            (layer[4], layer[5]) = Rotate(ka, 77);
            (k[18], k[19]) = Rotate(kr, 94);
            (k[20], k[21]) = Rotate(ka, 94);
            (k[22], k[23]) = Rotate(kl, 111);
            (kw[2], kw[3]) = Rotate(kb, 111);
        }
        return new CamelliaKeys(kw, k, layer);
    }

    private static UInt128 TwoRounds(UInt128 value, ulong sigma1, ulong sigma2)
    {
        ulong left = (ulong)(value >> 64);
        ulong right = unchecked((ulong)value);
        right ^= Camellia.F(left, sigma1);
        left ^= Camellia.F(right, sigma2);
        return ((UInt128)left << 64) | right;
    }

    private static (ulong Left, ulong Right) Rotate(UInt128 value, int bits)
    {
        UInt128 rotated = UInt128.RotateLeft(value, bits);
        return ((ulong)(rotated >> 64), unchecked((ulong)rotated));
    }
}
// ух е жесть а?