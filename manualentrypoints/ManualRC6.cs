#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

Console.Write("Введите текст (до 16 байт UTF-8): ");
var text = Encoding.UTF8.GetBytes(Console.ReadLine() ?? "");
if (text.Length > 16)
{
    Console.WriteLine("Текст не помещается в один блок RC6.");
    return;
}

Console.Write("Введите ключ (1–255 байт UTF-8): ");
var key = Encoding.UTF8.GetBytes(Console.ReadLine() ?? "");
if (key.Length is < 1 or > 255)
{
    Console.WriteLine("Неверная длина ключа.");
    return;
}

var cipher = new RC6(key);
var block = new byte[cipher.BlockSize];
text.CopyTo(block, 0);
var encrypted = new byte[cipher.BlockSize];
var decrypted = new byte[cipher.BlockSize];

cipher.EncryptBlock(block, encrypted);
cipher.DecryptBlock(encrypted, decrypted);

Console.WriteLine($"Зашифровано: {Convert.ToHexString(encrypted)}");
Console.WriteLine($"Расшифровано: {Encoding.UTF8.GetString(decrypted, 0, text.Length)}");
