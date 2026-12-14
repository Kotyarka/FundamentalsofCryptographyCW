using CryptoCourse.Client.Services;

namespace CryptoCourse.Client;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder().UseMauiApp<App>();
        builder.Services.AddSingleton(_ => new HttpClient { BaseAddress = new Uri("http://localhost:5000/") });
        builder.Services.AddSingleton<ApiService>();
        return builder.Build();
    }
}

public sealed class App(ApiService api) : Application
{
    protected override Window CreateWindow(IActivationState? activationState) =>
        new(new Views.StartPage(api)) { Title = "Koty Enhanced Ciphering Service" };
}
