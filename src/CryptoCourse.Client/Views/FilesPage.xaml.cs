using System.Net;
using System.Text;
using System.Text.Json;
using CryptoCourse.Client.Services;
using CryptoCourse.Cryptography;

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

    private async void Refresh(object? sender, EventArgs e)
    {
        if (!RefreshButton.IsEnabled) return;
        RefreshButton.IsEnabled = false;
        Files.IsVisible = false;
        ListStatus.IsVisible = true;
        ListStatus.Text = "Получаем список файлов…";
        try
        {
            var entries = await _api.GetFilesAsync();
            if (Window?.Page != this) return;
            Files.SelectedItem = null;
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
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or PermissionException
            or System.Runtime.InteropServices.COMException)
        {
            await DisplayAlertAsync("Выбор файла", "Не удалось открыть файл. Проверьте права доступа.", "ОК");
        }
    }
}
