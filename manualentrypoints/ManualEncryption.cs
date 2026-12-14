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
    string algorithm = Choose("Алгоритм", "RC6", "RC6", "Camellia");
    ISymmetricCipher cipher = algorithm == "RC6" ? new RC6() : new Camellia();

    bool file = Choose("Данные", "Текст", "Текст", "Файл") == "Файл";
    string input = Read(file ? "Путь к файлу" : "Введите текст");
    if (cipher is Camellia) Console.WriteLine("Ключ Camellia должен содержать 16, 24 или 32 байта.");
    var key = ReadKey();
    var mode = Enum.Parse<CipherMode>(Choose("Режим", "CBC", Enum.GetNames<CipherMode>()));
    var padding = Enum.Parse<PaddingMode>(Choose("Дополнение", "PKCS7", Enum.GetNames<PaddingMode>()));

    var iv = mode == CipherMode.ECB ? null : RandomBytes.GetBytes(cipher.BlockSize);
    var context = new SymmetricContext(cipher, key, mode, padding, iv);
    if (iv != null) Console.WriteLine($"IV: {Convert.ToHexString(iv)}");
    if (mode == CipherMode.RandomDelta) Console.WriteLine($"Delta: {Convert.ToHexString(context.Delta)}");

    bool match = file
        ? await TestFile(context, padding, input.Trim().Trim('"'))
        : await TestText(context, padding, input);

    Console.WriteLine(match ? "Проверка пройдена." : "Данные не совпадают.");
    return match ? 0 : 1;
}
catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
    or FormatException or System.Security.Cryptography.CryptographicException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static string Read(string prompt)
{
    Console.Write($"{prompt}: ");
    return Console.ReadLine() ?? throw new EndOfStreamException("Ввод прерван.");
}

static string Choose(string prompt, string fallback, params string[] options)
{
    Console.WriteLine(string.Join("   ", options.Select((name, i) => $"{i + 1}. {name}")));
    while (true)
    {
        string value = Read($"{prompt} [{fallback}]").Trim();
        if (value.Length == 0) return fallback;
        if (int.TryParse(value, out int index) && index >= 1 && index <= options.Length)
            return options[index - 1];
        foreach (var name in options)
            if (name.Equals(value, StringComparison.OrdinalIgnoreCase)) return name;
        Console.WriteLine("Введите номер или название из списка.");
    }
}

static byte[] ReadKey()
{
    string value = Read("Ключ (текст или hex:...)");
    var key = value.StartsWith("hex:", StringComparison.OrdinalIgnoreCase)
        ? Convert.FromHexString(value[4..]) : Encoding.UTF8.GetBytes(value);
    if (key.Length is < 1 or > 255)
        throw new ArgumentException("Ключ должен содержать от 1 до 255 байт.");
    return key;
}

static async Task<bool> TestText(SymmetricContext context, PaddingMode padding, string text)
{
    var input = Encoding.UTF8.GetBytes(text);
    var encrypted = await context.EncryptAsync(input);
    var restored = await context.DecryptAsync(encrypted, padding == PaddingMode.Zeros ? input.Length : null);
    Console.WriteLine($"Шифротекст (HEX): {Convert.ToHexString(encrypted)}");
    Console.WriteLine($"Расшифровано: {Encoding.UTF8.GetString(restored)}");
    return input.SequenceEqual(restored);
}

static async Task<bool> TestFile(SymmetricContext context, PaddingMode padding, string input)
{
    string encrypted = input + ".enc";
    string restored = input + ".restored";
    if (File.Exists(encrypted) || File.Exists(restored))
        throw new IOException("Файл .enc или .restored уже существует.");

    long? length = padding == PaddingMode.Zeros ? new FileInfo(input).Length : null;
    await context.EncryptAsync(input, encrypted);
    Console.WriteLine($"Зашифровано: {encrypted}");
    await context.DecryptAsync(encrypted, restored, length);
    Console.WriteLine($"Восстановлено: {restored}");

    await using var originalFile = File.OpenRead(input);
    await using var restoredFile = File.OpenRead(restored);
    var originalHash = await SHA256.HashDataAsync(originalFile);
    var restoredHash = await SHA256.HashDataAsync(restoredFile);
    return originalHash.SequenceEqual(restoredHash);
}
