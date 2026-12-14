namespace CryptoCourse.Client.Services;

public sealed class FileTransfer(ApiService api, FileEncryptionService encryption)
{
    public const string Extension = ".koty";

    private static FileStream TemporaryFile() => new(
        Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()),
        FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 81920,
        FileOptions.Asynchronous | FileOptions.DeleteOnClose);

    public async Task UploadAsync(string name, Stream input)
    {
        await using var encrypted = TemporaryFile();
        await Task.Run(() => encryption.EncryptAsync(input, encrypted));
        encrypted.Position = 0;
        await api.UploadAsync("/" + name + Extension, encrypted);
    }

    public async Task<string> DownloadAsync(string path, string folder)
    {
        string name = Path.GetFileName(path);
        if (!name.EndsWith(Extension, StringComparison.Ordinal))
            throw new InvalidDataException($"Выберите файл {Extension}.");
        name = name[..^Extension.Length];
        if (string.IsNullOrWhiteSpace(name) || name.EndsWith('.') || name.EndsWith(' ')
            || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new InvalidDataException("Некорректное имя файла.");

        string target = Path.Combine(folder, name);
        if (File.Exists(target) || Directory.Exists(target))
            throw new IOException("Такое имя уже занято. Выберите другую папку.");

        await using var encrypted = TemporaryFile();
        await api.DownloadAsync(path, encrypted);
        encrypted.Position = 0;

        string temporary = Path.Combine(folder, Path.GetRandomFileName());
        var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true);
        try
        {
            await using (output)
                await Task.Run(() => encryption.DecryptAsync(encrypted, output));
            File.Move(temporary, target);
            return target;
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }
}
