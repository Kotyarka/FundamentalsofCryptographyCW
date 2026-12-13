namespace CryptoCourse.Cryptography;

public interface ISymmetricCipher
{
    int BlockSize { get; }
    void SetKey(byte[] key);
    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);

    byte[] Encrypt(byte[] block)
    {
        var result = new byte[BlockSize];
        EncryptBlock(block, result);
        return result;
    }

    byte[] Decrypt(byte[] block)
    {
        var result = new byte[BlockSize];
        DecryptBlock(block, result);
        return result;
    }
}
