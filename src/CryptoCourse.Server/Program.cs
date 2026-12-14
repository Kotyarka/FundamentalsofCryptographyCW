using CryptoCourse.Server.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

var directory = Path.Combine(builder.Environment.ContentRootPath, "data");
Directory.CreateDirectory(directory);
var connection = new SqliteConnectionStringBuilder
{
    DataSource = Path.Combine(directory, "storage.db")
};
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connection.ConnectionString));

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    await db.Database.EnsureCreatedAsync();
}

app.Run();
