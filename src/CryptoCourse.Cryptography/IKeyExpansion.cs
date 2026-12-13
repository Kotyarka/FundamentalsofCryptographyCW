namespace CryptoCourse.Cryptography;

public interface IKeyExpansion<TSchedule>
{
    TSchedule Expand(ReadOnlySpan<byte> key);
}
