#:property PublishAot=false
#:project ../src/CryptoCourse.Cryptography/CryptoCourse.Cryptography.csproj

using System.Text;
using CryptoCourse.Cryptography;
using RandomBytes = System.Security.Cryptography.RandomNumberGenerator;
using SHA256 = System.Security.Cryptography.SHA256;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

try
{
    Console.WriteLine("Проверка шифрования и расшифрования. Enter выбирает значение в скобках.");
    while (Choose("Алгоритм", "RC6", "RC6", "Camellia") == "Camellia")
        Console.WriteLine("Camellia пока не реализована. Выберите RC6 или введите q для выхода.");

    bool file = Choose("Данные", "Текст", "Текст", "Файл") == "Файл";
    string input = Read(file ? "Путь к исходному файлу" : "Введите текст");
    if (file)
    {
        input = Path.GetFullPath(input.Trim().Trim('"'));
        if (!File.Exists(input)) throw new FileNotFoundException("Исходный файл не найден.");
    }

    int width = int.Parse(Choose("Размер слова, бит", "32", "16", "32", "64"));
    int rounds;
    while (!int.TryParse(Read("Раунды", "20"), out rounds) || rounds is < 0 or > 1000000)
        Console.WriteLine("Для ручного теста введите число от 0 до 1000000.");

    ISymmetricCipher cipher = new RC6(width, rounds);
    var key = ReadKey();
    var mode = Enum.Parse<CipherMode>(Choose("Режим", "CBC", Enum.GetNames<CipherMode>()));
    var padding = Enum.Parse<PaddingMode>(Choose("Дополнение", "PKCS7", Enum.GetNames<PaddingMode>()));
    var iv = mode == CipherMode.ECB ? null : ReadParameter("IV", cipher.BlockSize);
    var delta = mode == CipherMode.RandomDelta ? ReadParameter("Delta", cipher.BlockSize, true) : null;

    var context = new SymmetricContext(cipher, key, mode, padding, iv, delta);
    Console.WriteLine($"RC6-{width}/{rounds}/{key.Length} | {mode} | {padding} | блок {cipher.BlockSize} байт");
    if (iv != null) Console.WriteLine($"IV: {Convert.ToHexString(iv)}");
    if (delta != null) Console.WriteLine($"Delta: {Convert.ToHexString(delta)}");

    bool match;
    if (file)
    {
        string encrypted = input + ".enc";
        string restored = input + ".restored";
        if (File.Exists(encrypted) || File.Exists(restored))
            throw new IOException("Файл .enc или .restored уже существует. Выберите другое имя исходного файла.");

        long length = new FileInfo(input).Length;
        await context.EncryptAsync(input, encrypted);
        Console.WriteLine($"Зашифровано: {encrypted}");
        await context.DecryptAsync(encrypted, restored, padding == PaddingMode.Zeros ? length : null);
        Console.WriteLine($"Восстановлено: {restored}");
        await using var originalFile = File.OpenRead(input);
        await using var restoredFile = File.OpenRead(restored);
        var originalHash = await SHA256.HashDataAsync(originalFile);
        var restoredHash = await SHA256.HashDataAsync(restoredFile);
        match = originalHash.SequenceEqual(restoredHash);
        Console.WriteLine($"SHA-256 исходного:       {Convert.ToHexString(originalHash)}");
        Console.WriteLine($"SHA-256 восстановленного: {Convert.ToHexString(restoredHash)}");
    }
    else
    {
        var bytes = Encoding.UTF8.GetBytes(input);
        var encrypted = await context.EncryptAsync(bytes);
        var restored = await context.DecryptAsync(encrypted, padding == PaddingMode.Zeros ? bytes.Length : null);
        Console.WriteLine($"Шифротекст (HEX): {Convert.ToHexString(encrypted)}");
        Console.WriteLine($"Расшифровано: {Encoding.UTF8.GetString(restored)}");
        match = bytes.SequenceEqual(restored);
    }

    Console.WriteLine(match ? "Проверка пройдена." : "Ошибка: данные не совпадают.");
    return match ? 0 : 1;
}
catch (OperationCanceledException)
{
    return 0;
}
catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
    or System.Security.Cryptography.CryptographicException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static string Read(string prompt, string? fallback = null)
{
    Console.Write(fallback == null ? $"{prompt}: " : $"{prompt} [{fallback}]: ");
    string value = Console.ReadLine() ?? throw new EndOfStreamException("Ввод прерван.");
    return value.Length == 0 && fallback != null ? fallback : value;
}

static string Choose(string prompt, string fallback, params string[] options)
{
    Console.WriteLine(string.Join("   ", options.Select((name, i) => $"{i + 1}. {name}")));
    while (true)
    {
        string value = Read(prompt, fallback).Trim();
        if (value.Equals("q", StringComparison.OrdinalIgnoreCase)) throw new OperationCanceledException();
        foreach (var option in options)
            if (option.Equals(value, StringComparison.OrdinalIgnoreCase)) return option;
        if (int.TryParse(value, out int index) && index >= 1 && index <= options.Length)
            return options[index - 1];
        Console.WriteLine("Введите номер или название из списка.");
    }
}

static byte[] ReadKey()
{
    while (true)
    {
        string value = Read("Учебный ключ (текст или hex:...)");
        try
        {
            var bytes = value.StartsWith("hex:", StringComparison.OrdinalIgnoreCase)
                ? Convert.FromHexString(value[4..]) : Encoding.UTF8.GetBytes(value);
            if (bytes.Length is >= 1 and <= 255) return bytes;
        }
        catch (FormatException)
        {
            Console.WriteLine("После hex: укажите пары шестнадцатеричных цифр.");
            continue;
        }
        Console.WriteLine("Ключ должен содержать от 1 до 255 байт.");
    }
}

static byte[] ReadParameter(string name, int size, bool odd = false)
{
    while (true)
    {
        string value = Read($"{name} в HEX, Enter для генерации");
        if (value.Length == 0)
        {
            var random = RandomBytes.GetBytes(size);
            if (odd) random[^1] |= 1;
            return random;
        }
        var bytes = new byte[size];
        if (value.Length == 2 * size &&
            Convert.FromHexString(value, bytes, out _, out _) == System.Buffers.OperationStatus.Done &&
            (!odd || (bytes[^1] & 1) == 1))
            return bytes;
        Console.WriteLine($"Нужно {2 * size} HEX-символов." + (odd ? " Delta должна быть нечётной." : ""));
    }
}
