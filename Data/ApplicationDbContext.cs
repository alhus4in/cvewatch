using CveWatch.Models;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace CveWatch.Data;

// The database: the Identity tables (users, roles) plus our Cves table
public class ApplicationDbContext : IdentityDbContext<ApplicationUser>
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options)
    {
    }

    public DbSet<Cve> Cves { get; set; }

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        // two rows can never have the same CVE ID
        builder.Entity<Cve>().HasIndex(c => c.CveId).IsUnique();
    }
}
