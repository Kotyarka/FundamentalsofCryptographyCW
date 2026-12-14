#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

Console.Write("Блок (16 байт HEX, Enter — пример из PDF): ");
string input = Console.ReadLine() ?? "";

try
{
    const string example = "0123456789ABCDEFFEDCBA9876543210";
    var block = Convert.FromHexString(input.Length == 0 ? example : input);
    ISymmetricCipher cipher = new Camellia(ReadKey(example));
    var encrypted = cipher.Encrypt(block);
    var restored = cipher.Decrypt(encrypted);
    Console.WriteLine($"Зашифровано: {Convert.ToHexString(encrypted)}");
    Console.WriteLine($"Расшифровано: {Convert.ToHexString(restored)}");
    return block.SequenceEqual(restored) ? 0 : 1;
}
catch (Exception error) when (error is FormatException or ArgumentException or EndOfStreamException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static byte[] ReadKey(string example)
{
        Console.WriteLine($"Введите ключ длиной 16, 24 или 32 байта.");
        Console.WriteLine("русская букова занимает 2 байта, английская букова или цифера — 1 байт.");
        Console.WriteLine("Пробел и спецсимволы ASCII (!, @, #) занимают по 1 байту. Другие символы могут занимать больше поэтому лучше не надо.");
        Console.WriteLine("Для ключа в HEX введите префикс hex: и 32, 48 или 64 шестнадцатеричные цифры.");
    while (true)
    {
        Console.Write("Ключ (Enter — пример из PDF): ");
        string value = Console.ReadLine() ?? throw new EndOfStreamException("Ввод прерван.");
        if (value.Length == 0) return Convert.FromHexString(example);

        try
        {
            byte[] key;
            if (value.StartsWith("text:", StringComparison.OrdinalIgnoreCase))
                key = Encoding.UTF8.GetBytes(value[5..]);
            else if (value.StartsWith("hex:", StringComparison.OrdinalIgnoreCase))
                key = Convert.FromHexString(value[4..]);
            else if (value.Length is 32 or 48 or 64 && value.All(Uri.IsHexDigit))
                key = Convert.FromHexString(value);
            else
                key = Encoding.UTF8.GetBytes(value);

            if (key.Length is 16 or 24 or 32) return key;
            Console.WriteLine($"Длина ключа в байтах: {key.Length}. Нужно 16, 24 или 32 байта.");
        }
        catch (FormatException)
        {
            Console.WriteLine("После hex: введите пары шестнадцатеричных цифр без пробелов.");
        }
    }
}
