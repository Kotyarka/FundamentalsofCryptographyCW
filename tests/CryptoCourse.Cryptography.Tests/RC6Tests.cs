using Xunit;

namespace CryptoCourse.Cryptography.Tests;

public class RC6Tests
{
    private const string Zero = "00000000000000000000000000000000";
    private const string Plain = "02132435465768798A9BACBDCEDFE0F1";
    private const string Key128 = "0123456789ABCDEF0112233445566778";
    private const string Key192 = Key128 + "899AABBCCDDEEFF0";
    private const string Key256 = Key192 + "1032547698BADCFE";

    public static TheoryData<string, string, string> Vectors => new()
    {
        { Zero, Zero, "8FC3A53656B1F778C129DF4E9848A41E" },
        { Key128, Plain, "524E192F4715C6231F51F6367EA43F18" },
        { Zero + "0000000000000000", Zero, "6CD61BCB190B30384E8A3F168690AE82" },
        { Key192, Plain, "688329D019E505041E52E92AF95291D4" },
        { Zero + Zero, Zero, "8F5FBD0510D15FA893FA3FDA6E857EC2" },
        { Key256, Plain, "C8241816F0D7E48920AD16A1674E5D48" }
    };

    [Theory]
    [MemberData(nameof(Vectors))]
    public void EncryptMatchesPdf(string key, string plain, string encrypted)
    {
        var cipher = new RC6(Convert.FromHexString(key));
        var result = new byte[cipher.BlockSize];
        cipher.EncryptBlock(Convert.FromHexString(plain), result);
        Assert.Equal(encrypted, Convert.ToHexString(result));
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void DecryptMatchesPdf(string key, string plain, string encrypted)
    {
        var cipher = new RC6(Convert.FromHexString(key));
        var result = new byte[cipher.BlockSize];
        cipher.DecryptBlock(Convert.FromHexString(encrypted), result);
        Assert.Equal(plain, Convert.ToHexString(result));
    }

    [Fact]
    public void SymmetricCipherUsesNewKeyForBothDirections()
    {
        ISymmetricCipher cipher = new RC6(new byte[16]);
        Assert.Equal("8FC3A53656B1F778C129DF4E9848A41E", Convert.ToHexString(cipher.Encrypt(new byte[16])));
        cipher.SetKey(Convert.FromHexString(Key192));
        var block = Convert.FromHexString(Plain);
        var encrypted = cipher.Encrypt(block);
        Assert.Equal("688329D019E505041E52E92AF95291D4", Convert.ToHexString(encrypted));
        Assert.Equal(Plain, Convert.ToHexString(cipher.Decrypt(encrypted)));
    }

    [Fact]
    public void CanReuseCipherAndOverwriteInput()
    {
        ISymmetricCipher cipher = new RC6(Convert.FromHexString(Key128));
        var block = Convert.FromHexString(Plain);
        cipher.EncryptBlock(block, block);
        cipher.DecryptBlock(block, block);
        Assert.Equal(Plain, Convert.ToHexString(block));
    }

    [Theory]
    [InlineData(16, 12, 7, "A0236903573D64E0")]
    [InlineData(64, 24, 17, "9D1661F6E9D45E2D1230D8C77D5BBE5C3DF174B6E26B31E2C94136AA33065167")]
    [InlineData(32, 0, 0, "6CBA291A2E6DD4D842C4333EC7FFC180")]
    [InlineData(32, 1, 255, "2180A774CB717C8F670BDDCFF2A3CD89")]
    public void CustomParameters(int w, int r, int b, string expected)
    {
        var key = Enumerable.Range(0, b).Select(i => (byte)i).ToArray();
        var cipher = new RC6(key, wordSize: w, rounds: r);
        Assert.Equal(w / 2, cipher.BlockSize);
        Assert.Equal(b, cipher.KeySize);
        var plain = Enumerable.Range(0, cipher.BlockSize).Select(i => (byte)i).ToArray();
        var result = new byte[cipher.BlockSize];
        cipher.EncryptBlock(plain, result);
        Assert.Equal(expected, Convert.ToHexString(result));
        cipher.DecryptBlock(result, result);
        Assert.Equal(plain, result);
    }

    [Fact]
    public void SeparateKeyExpansionMatchesFirstPdfVector()
    {
        IKeyExpansion<ulong[]> expansion = new RC6KeyExpansion();
        ulong[] schedule = expansion.Expand(new byte[16]);
        Assert.Equal(44, schedule.Length);

        ulong a = 0, b = 0, c = 0, d = 0;
        new RC6().Encryption(ref a, ref b, ref c, ref d, S: schedule);
        Assert.Equal((0x36A5C38FUL, 0x78F7B156UL, 0x4EDF29C1UL, 0x1EA44898UL), (a, b, c, d));
    }

    [Fact]
    public void RegistersMatchFirstPdfVectorWithDefaultParameters()
    {
        var cipher = new RC6(new byte[16]);
        ulong a = 0, b = 0, c = 0, d = 0;
        cipher.Encryption(ref a, ref b, ref c, ref d);
        Assert.Equal((0x36A5C38FUL, 0x78F7B156UL, 0x4EDF29C1UL, 0x1EA44898UL), (a, b, c, d));
        cipher.Decryption(ref a, ref b, ref c, ref d);
        Assert.Equal((0UL, 0UL, 0UL, 0UL), (a, b, c, d));
    }

    [Fact]
    public void ExplicitScheduleAndRoundCountOverrideDefaults()
    {
        var cipher = new RC6(new byte[16]);
        ulong a = uint.MaxValue, b = 2, c = 3, d = 4;
        ulong[] keys = [10, 20, 30, 40];
        cipher.Encryption(ref a, ref b, ref c, ref d, r: 0, S: keys);
        Assert.Equal((29UL, 12UL, 43UL, 24UL), (a, b, c, d));
        cipher.Decryption(ref a, ref b, ref c, ref d, r: 0, S: keys);
        Assert.Equal((0xFFFFFFFFUL, 2UL, 3UL, 4UL), (a, b, c, d));
    }

    [Fact]
    public void ChangingRoundsRecomputesScheduleWithoutChangingDefaults()
    {
        var cipher = new RC6(new byte[16]);
        var keys = new RC6(new byte[16], rounds: 12).RoundKeys;
        ulong a = 1, b = 2, c = 3, d = 4;
        cipher.Encryption(ref a, ref b, ref c, ref d, r: 12);
        cipher.Decryption(ref a, ref b, ref c, ref d, r: 12, S: keys);
        Assert.Equal((1UL, 2UL, 3UL, 4UL), (a, b, c, d));
        Assert.Equal(44, cipher.RoundKeys.Length);
    }

    [Fact]
    public void InvalidScheduleIsRejectedBeforeChangingRegisters()
    {
        var cipher = new RC6(new byte[16]);
        ulong a = 1, b = 2, c = 3, d = 4;
        Assert.Throws<ArgumentException>(() =>
            cipher.Encryption(ref a, ref b, ref c, ref d, r: 1, S: new ulong[5]));
        Assert.Equal((1UL, 2UL, 3UL, 4UL), (a, b, c, d));
    }

    [Fact]
    public void DefaultsMatchPdf()
    {
        var cipher = new RC6(new byte[16]);
        Assert.Equal(32, cipher.WordSize);
        Assert.Equal(20, cipher.Rounds);
        Assert.Equal(16, cipher.BlockSize);
    }

    [Fact]
    public void RejectsInvalidParameters()
    {
        Assert.Throws<ArgumentException>(() => new RC6(new byte[256]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RC6(new byte[16], wordSize: 24));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RC6(new byte[16], rounds: -1));
    }

    [Theory]
    [InlineData(15, 16)]
    [InlineData(17, 16)]
    [InlineData(16, 15)]
    public void RejectsInvalidBufferSizes(int inputSize, int outputSize)
    {
        var cipher = new RC6(new byte[16]);
        var input = new byte[inputSize];
        var output = new byte[outputSize];
        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(input, output));
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(input, output));
    }
}
