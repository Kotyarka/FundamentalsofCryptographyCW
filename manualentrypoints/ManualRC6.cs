#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

Console.Write("Введите текст (до 16 байт UTF-8): ");
string text = Console.ReadLine() ?? "";

Console.Write("Введите ключ (до 255 байт UTF-8): ");
string key = Console.ReadLine() ?? "";

if (Encoding.UTF8.GetByteCount(key) is < 1 or > 255)
{
    Console.WriteLine("Длина ключа должна быть от 1 до 255 байт.");
    return;
}

ISymmetricCipher rc6 = new RC6(Encoding.UTF8.GetBytes(key));
if (Encoding.UTF8.GetByteCount(text) > rc6.BlockSize)
{
    Console.WriteLine("Текст не помещается в один блок RC6 (16 байт).");
    return;
}

var input = new byte[rc6.BlockSize];
int length = Encoding.UTF8.GetBytes(text, input);
var encrypted = rc6.Encrypt(input);
var decrypted = rc6.Decrypt(encrypted);

Console.WriteLine($"Зашифровано: {Convert.ToHexString(encrypted)}");
Console.WriteLine($"Расшифровано: {Encoding.UTF8.GetString(decrypted, 0, length)}");
