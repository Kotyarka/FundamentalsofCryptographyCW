using CryptoCourse.Server.Models;
using Microsoft.EntityFrameworkCore;

namespace CryptoCourse.Server.Persistence;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>().HasIndex(user => user.Login).IsUnique();
    }
}
