#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

Console.Write("Введите текст: ");
string text = Console.ReadLine() ?? "";

Console.Write("Введите ключ (до 255 байт UTF-8): ");
string key = Console.ReadLine() ?? "";

if (Encoding.UTF8.GetByteCount(key) is < 1 or > 255)
{
    Console.WriteLine("Длина ключа должна быть от 1 до 255 байт.");
    return;
}

var cipher = new RC6();
Console.Write($"Режим ({string.Join(", ", Enum.GetNames<CipherMode>())}): ");
if (!Enum.TryParse<CipherMode>(Console.ReadLine(), true, out var mode) || !Enum.IsDefined(mode))
{
    Console.WriteLine("Неизвестный режим.");
    return;
}

Console.Write($"Дополнение ({string.Join(", ", Enum.GetNames<PaddingMode>())}): ");
if (!Enum.TryParse<PaddingMode>(Console.ReadLine(), true, out var padding) || !Enum.IsDefined(padding))
{
    Console.WriteLine("Неизвестное дополнение.");
    return;
}

var iv = mode == CipherMode.ECB ? null : System.Security.Cryptography.RandomNumberGenerator.GetBytes(cipher.BlockSize);
var context = new SymmetricContext(cipher, Encoding.UTF8.GetBytes(key), mode, padding, iv);
var input = Encoding.UTF8.GetBytes(text);
var encrypted = await context.EncryptAsync(input);
var decrypted = await context.DecryptAsync(encrypted, padding == PaddingMode.Zeros ? input.Length : null);

if (iv != null) Console.WriteLine($"IV: {Convert.ToHexString(iv)}");
if (mode == CipherMode.RandomDelta) Console.WriteLine($"Delta: {Convert.ToHexString(context.Delta)}");
Console.WriteLine($"Зашифровано: {Convert.ToHexString(encrypted)}");
Console.WriteLine($"Расшифровано: {Encoding.UTF8.GetString(decrypted)}");
