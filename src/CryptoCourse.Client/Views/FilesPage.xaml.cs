using System.Net;
using System.Text;
using System.Text.Json;
using CryptoCourse.Client.Services;
using CryptoCourse.Contracts;
using CryptoCourse.Cryptography;
using CryptographicException = System.Security.Cryptography.CryptographicException;

namespace CryptoCourse.Client.Views;

public partial class FilesPage : ContentPage
{
    private readonly ApiService _api;
    private FileResult? _localFile;

    public FilesPage(ApiService api, string login)
    {
        InitializeComponent();
        _api = api;
        Account.Text = login;
        Algorithm.ItemsSource = new[] { nameof(RC6), nameof(Camellia) };
        Algorithm.SelectedIndex = 0;
        Mode.ItemsSource = Enum.GetValues<CipherMode>();
        Mode.SelectedItem = CipherMode.CBC;
        PaddingPicker.ItemsSource = Enum.GetValues<PaddingMode>();
        PaddingPicker.SelectedItem = PaddingMode.PKCS7;
        Algorithm.SelectedIndexChanged += (_, _) => UpdateKeyHint();
        KeyEntry.TextChanged += (_, _) => UpdateKeyHint();
        UpdateKeyHint();
        Panels.SizeChanged += (_, _) =>
        {
            bool wide = Panels.Width >= 760;
            Grid.SetRow(Settings, wide ? 0 : 1);
            Grid.SetColumn(Settings, wide ? 1 : 0);
            Settings.WidthRequest = wide ? 340 : -1;
        };
        Loaded += Refresh;
    }

    private void Logout(object? sender, EventArgs e) => EndSession();

    private void EndSession()
    {
        if (Window?.Page != this) return;
        _api.Logout();
        KeyEntry.Text = "";
        _localFile = null;
        Window.Page = new StartPage(_api);
    }

    private void UpdateKeyHint()
    {
        int bytes = Encoding.UTF8.GetByteCount(KeyEntry.Text ?? "");
        string required = Algorithm.SelectedIndex == 0 ? "1–255" : "16, 24 или 32";
        KeyHint.Text = $"Вписано {bytes} байт. Для {Algorithm.SelectedItem} нужно {required} Б.";
    }

    private async void Refresh(object? sender, EventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        RefreshButton.IsEnabled = false;
        UploadButton.IsEnabled = false;
        DownloadButton.IsEnabled = false;
        Files.SelectedItem = null;
        Files.IsVisible = false;
        ListStatus.IsVisible = true;
        ListStatus.Text = "Получаем список файлов…";
        try
        {
            var entries = await _api.GetFilesAsync();
            if (Window?.Page != this) return;
            Files.ItemsSource = entries.OrderBy(file => file.Path).ToArray();
            Files.IsVisible = entries.Length > 0;
            ListStatus.IsVisible = entries.Length == 0;
            ListStatus.Text = "В хранилище пока нет файлов.";
        }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Unauthorized)
        {
            if (Window?.Page != this) return;
            await DisplayAlertAsync("Сеанс завершён", "Войдите снова.", "ОК");
            EndSession();
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or IOException or JsonException)
        {
            ListStatus.Text = "Не удалось получить список. Проверьте соединение и нажмите «Обновить».";
        }
        finally
        {
            RefreshButton.IsEnabled = true;
            UploadButton.IsEnabled = _localFile != null;
        }
    }

    private async void ChooseFile(object sender, EventArgs e)
    {
        try
        {
            var file = await FilePicker.Default.PickAsync();
            if (file is null) return;
            _localFile = file;
            LocalName.Text = _localFile.FileName;
            UploadButton.IsEnabled = true;
            Status.Text = "";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or PermissionException
            or System.Runtime.InteropServices.COMException)
        {
            await DisplayAlertAsync("Выбор файла", "Не удалось открыть файл. Проверьте права доступа.", "ОК");
        }
    }

    private void FileSelected(object sender, SelectionChangedEventArgs e) =>
        DownloadButton.IsEnabled = Files.SelectedItem is FileEntry;

    private async Task<string?> PickFolderAsync()
    {
        var picker = new Windows.Storage.Pickers.FolderPicker();
        picker.FileTypeFilter.Add("*");
        var handle = WinRT.Interop.WindowNative.GetWindowHandle(Window.Handler!.PlatformView);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, handle);
        var folder = await picker.PickSingleFolderAsync();
        return folder?.Path;
    }

    private async void Transfer(object sender, EventArgs e)
    {
        if (Progress.IsRunning) return;
        bool upload = sender == UploadButton;
        var local = _localFile;
        var remote = Files.SelectedItem as FileEntry;
        if (upload ? local is null : remote is null) return;

        var key = Encoding.UTF8.GetBytes(KeyEntry.Text ?? "");
        bool camellia = Algorithm.SelectedIndex == 1;
        Status.TextColor = Color.FromArgb("#AD2638");
        if (camellia ? key.Length is not (16 or 24 or 32) : key.Length is < 1 or > 255)
        {
            Status.Text = "Проверьте длину ключа в байтах.";
            KeyEntry.Focus();
            return;
        }

        var encryption = new FileEncryptionService(key, camellia ? new Camellia() : new RC6(),
            (CipherMode)Mode.SelectedItem, (PaddingMode)PaddingPicker.SelectedItem);
        var transfer = new FileTransfer(_api, encryption);
        Panels.IsEnabled = LogoutButton.IsEnabled = false;
        Progress.IsVisible = Progress.IsRunning = true;
        Status.TextColor = Color.FromArgb("#036CB5");
        Status.Text = "";
        try
        {
            if (upload)
            {
                Status.Text = "Шифрование и загрузка…";
                await using var input = await local!.OpenReadAsync();
                await transfer.UploadAsync(local.FileName, input);
                Status.Text = $"Загружен файл {local.FileName}{FileTransfer.Extension}";
                await RefreshAsync();
            }
            else
            {
                string? folder = await PickFolderAsync();
                if (string.IsNullOrEmpty(folder)) return;
                Status.Text = "Скачивание и расшифрование…";
                string saved = await transfer.DownloadAsync(remote!.Path, folder);
                Status.Text = $"Файл сохранён: {saved}";
            }
        }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.Unauthorized)
        {
            await DisplayAlertAsync("Сеанс завершён", "Войдите снова.", "ОК");
            EndSession();
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException
            or CryptographicException or ArgumentException or NotSupportedException or UnauthorizedAccessException
            or OperationCanceledException or System.Runtime.InteropServices.COMException)
        {
            Status.TextColor = Color.FromArgb("#AD2638");
            Status.Text = error switch
            {
                HttpRequestException { StatusCode: HttpStatusCode.Conflict } => "Файл с таким именем уже есть на сервере.",
                HttpRequestException { StatusCode: HttpStatusCode.NotFound } => "Файл не найден. Обновите список.",
                HttpRequestException { StatusCode: HttpStatusCode.RequestEntityTooLarge } => "Файл превышает лимит сервера.",
                HttpRequestException or OperationCanceledException => "Не удалось передать файл. Проверьте соединение.",
                CryptographicException or EndOfStreamException or ArgumentException => "Проверьте файл, ключ и параметры шифрования.",
                IOException or InvalidDataException => error.Message,
                _ => "Не удалось открыть файл или папку. Проверьте права доступа."
            };
        }
        finally
        {
            Progress.IsVisible = Progress.IsRunning = false;
            Panels.IsEnabled = LogoutButton.IsEnabled = true;
        }
    }
}
