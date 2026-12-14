using System.Net;
using System.Text.Json;
using CryptoCourse.Client.Services;

namespace CryptoCourse.Client.Views;

public partial class StartPage : ContentPage
{
    private readonly ApiService _api;

    public StartPage(ApiService api)
    {
        InitializeComponent();
        _api = api;
    }

    private void FocusPassword(object sender, EventArgs e) => PasswordEntry.Focus();
    private async void Login(object sender, EventArgs e) => await SubmitAsync(register: false);
    private async void Register(object sender, EventArgs e) => await SubmitAsync(register: true);

    private async Task SubmitAsync(bool register)
    {
        if (!Form.IsEnabled) return;
        var login = LoginEntry.Text;
        var password = PasswordEntry.Text;
        if (string.IsNullOrWhiteSpace(login) || string.IsNullOrWhiteSpace(password))
        {
            ShowStatus("Введите логин и пароль.");
            return;
        }

        Form.IsEnabled = false;
        Status.IsVisible = false;
        Progress.IsVisible = Progress.IsRunning = true;
        try
        {
            if (register)
            {
                var code = await _api.RegisterAsync(login, password);
                ShowStatus(code switch
                {
                    HttpStatusCode.Created => "Аккаунт создан. Нажмите «Войти».",
                    HttpStatusCode.Conflict => "Логин занят. Выберите другой или войдите.",
                    HttpStatusCode.BadRequest => "Проверьте логин и пароль.",
                    _ => "Не удалось создать аккаунт. Попробуйте позже."
                }, code == HttpStatusCode.Created);
            }
            else if (await _api.LoginAsync(login, password))
            {
                PasswordEntry.Text = "";
                Form.IsVisible = false;
                Heading.Text = "Вход выполнен";
                ShowStatus($"Вы вошли как {login}.", true);
            }
            else
            {
                ShowStatus("Неверный логин или пароль.");
            }
        }
        catch (HttpRequestException)
        {
            ShowStatus("Ошибка связи. Проверьте, запущен ли сервер.");
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Сервер не ответил вовремя. Повторите попытку.");
        }
        catch (Exception error) when (error is JsonException or IOException or FormatException)
        {
            ShowStatus("Не удалось прочитать ответ сервера.");
        }
        finally
        {
            Form.IsEnabled = true;
            Progress.IsVisible = Progress.IsRunning = false;
        }
    }

    private void ShowStatus(string message, bool success = false)
    {
        Status.Text = message;
        Status.TextColor = Color.FromArgb(success ? "#087052" : "#AD2638");
        Status.IsVisible = true;
    }
}
