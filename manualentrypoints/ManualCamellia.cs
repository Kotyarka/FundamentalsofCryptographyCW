#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

try
{
    const string example = "0123456789ABCDEFFEDCBA9876543210";
    Console.WriteLine("В блок помещается до 16 байт UTF-8. Русская букова занимает 2 байта, английская букова, цифера 0–9 или пробел — 1 байт.");
    Console.WriteLine("Для блока в HEX введите 32 шестнадцатеричные цифры с префиксом hex: или без него.");
    byte[] block;
    int? textLength = null;
    while (true)
    {
        Console.Write("Введите текст или HEX (Enter — пример из PDF): ");
        string input = Console.ReadLine() ?? throw new EndOfStreamException("Ввод прерван.");
        if (input.Length == 0) input = example;
        bool hasHexPrefix = input.StartsWith("hex:", StringComparison.OrdinalIgnoreCase);
        if (hasHexPrefix) input = input[4..];
        if (input.Length == 32 && input.All(Uri.IsHexDigit))
        {
            block = Convert.FromHexString(input);
            break;
        }
        if (hasHexPrefix)
        {
            Console.WriteLine("Для блока нужно ровно 32 шестнадцатеричные цифры без пробелов.");
            continue;
        }

        if (input.StartsWith("text:", StringComparison.OrdinalIgnoreCase)) input = input[5..];
        int length = Encoding.UTF8.GetByteCount(input);
        if (length <= 16)
        {
            block = new byte[16];
            textLength = Encoding.UTF8.GetBytes(input, block);
            break;
        }
        Console.WriteLine($"Длина текста в байтах: {length}. Сократите текст до 16 байт.");
    }

    ISymmetricCipher cipher = new Camellia(ReadKey(example));
    var encrypted = cipher.Encrypt(block);
    var restored = cipher.Decrypt(encrypted);
    Console.WriteLine($"Зашифровано: {Convert.ToHexString(encrypted)}");
    string result = textLength is int count ? Encoding.UTF8.GetString(restored, 0, count) : Convert.ToHexString(restored);
    Console.WriteLine($"Расшифровано: {result}");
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
