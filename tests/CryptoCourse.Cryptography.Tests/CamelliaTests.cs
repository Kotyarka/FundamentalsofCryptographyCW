using Xunit;

namespace CryptoCourse.Cryptography.Tests;

public class CamelliaTests
{
    private const string Plain = "0123456789ABCDEFFEDCBA9876543210";
    private const string Key128 = "0123456789ABCDEFFEDCBA9876543210";
    private const string Key192 = Key128 + "0011223344556677";
    private const string Key256 = Key192 + "8899AABBCCDDEEFF";

    public static TheoryData<string, string> AppendixB => new()
    {
        { Key128, "67673138549669730857065648EABE43" },
        { Key192, "B4993401B3E996F84EE5CEE7D79B09B9" },
        { Key256, "9ACC237DFF16D76C20EF7C919E3A7509" }
    };

    [Theory]
    [MemberData(nameof(AppendixB))]
    public void EncryptMatchesPdf(string key, string expected)
    {
        ISymmetricCipher cipher = new Camellia(Convert.FromHexString(key));
        Assert.Equal(expected, Convert.ToHexString(cipher.Encrypt(Convert.FromHexString(Plain))));
    }

    [Theory]
    [MemberData(nameof(AppendixB))]
    public void DecryptMatchesPdf(string key, string encrypted)
    {
        var cipher = new Camellia();
        cipher.SetKey(Convert.FromHexString(key));
        var block = Convert.FromHexString(encrypted);
        cipher.DecryptBlock(block, block);
        Assert.Equal(Plain, Convert.ToHexString(block));
    }

    [Fact]
    public void ReplacingKeyUpdatesAllSubkeys()
    {
        ISymmetricCipher cipher = new Camellia(Convert.FromHexString(Key256));
        cipher.SetKey(Convert.FromHexString(Key128));
        Assert.Equal("67673138549669730857065648EABE43", Convert.ToHexString(cipher.Encrypt(Convert.FromHexString(Plain))));
    }

    [Fact]
    public void Key192MatchesComplementedExtensionTo256()
    {
        IKeyExpansion<CamelliaKeys> expansion = new CamelliaKeyExpansion();
        var shortKeys = expansion.Expand(Convert.FromHexString(Key192));
        var longKeys = expansion.Expand(Convert.FromHexString(Key192 + "FFEEDDCCBBAA9988"));
        Assert.Equal(longKeys.Kw, shortKeys.Kw);
        Assert.Equal(longKeys.K, shortKeys.K);
        Assert.Equal(longKeys.Kl, shortKeys.Kl);
    }

    [Theory]
    [InlineData(16, 18, 4)]
    [InlineData(24, 24, 6)]
    [InlineData(32, 24, 6)]
    public void ScheduleMatchesTables(int bytes, int rounds, int layerKeys)
    {
        var keys = new CamelliaKeyExpansion().Expand(new byte[bytes]);
        Assert.Equal(4, keys.Kw.Length);
        Assert.Equal(rounds, keys.K.Length);
        Assert.Equal(layerKeys, keys.Kl.Length);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(23)]
    [InlineData(25)]
    [InlineData(31)]
    [InlineData(33)]
    public void RejectsWrongKeySize(int size) =>
        Assert.Throws<ArgumentException>(() => new Camellia(new byte[size]));

    [Fact]
    public void RejectsUnsetKeyAndInvalidBuffers()
    {
        var cipher = new Camellia();
        var block = new byte[16];
        Assert.Throws<InvalidOperationException>(() => cipher.EncryptBlock(block, block));
        Assert.Throws<InvalidOperationException>(() => cipher.DecryptBlock(block, block));
        cipher.SetKey(block);
        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(new byte[15], block));
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(new byte[17], block));
        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(block, new byte[15]));
    }
}
