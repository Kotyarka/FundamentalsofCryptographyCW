#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

Console.Write("Блок (16 байт HEX, Enter — пример из PDF): ");
string input = Console.ReadLine() ?? "";
Console.Write("Ключ (16, 24 или 32 байта HEX, Enter — пример на 128 бит): ");
string key = Console.ReadLine() ?? "";

try
{
    const string example = "0123456789ABCDEFFEDCBA9876543210";
    var block = Convert.FromHexString(input.Length == 0 ? example : input);
    ISymmetricCipher cipher = new Camellia(Convert.FromHexString(key.Length == 0 ? example : key));
    var encrypted = cipher.Encrypt(block);
    var restored = cipher.Decrypt(encrypted);
    Console.WriteLine($"Зашифровано: {Convert.ToHexString(encrypted)}");
    Console.WriteLine($"Расшифровано: {Convert.ToHexString(restored)}");
    return block.SequenceEqual(restored) ? 0 : 1;
}
catch (Exception error) when (error is FormatException or ArgumentException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}
