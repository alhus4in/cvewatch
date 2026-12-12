using CveWatch.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace CveWatch.Data;

// Runs at start-up: creates the database, the 12 CVEs and the one admin account
public static class SeedData
{
    // Demo admin account (written in the report). Use a password made only for this project.
    public const string AdminEmail = "admin@cvewatch.com";
    public const string AdminPassword = "CveWatch2026";

    public static async Task InitializeAsync(IServiceProvider services)
    {
        var context = services.GetRequiredService<ApplicationDbContext>();
        await context.Database.EnsureCreatedAsync();

        // a database made before the IsLatest column existed gets the column, keeping each CVE in its old table
        await context.Database.ExecuteSqlRawAsync(
            "IF COL_LENGTH('Cves', 'IsLatest') IS NULL BEGIN " +
            "ALTER TABLE Cves ADD IsLatest bit NOT NULL CONSTRAINT DF_Cves_IsLatest DEFAULT 1; " +
            "EXEC('UPDATE Cves SET IsLatest = CASE WHEN IsPast = 1 THEN 0 ELSE 1 END'); END");

        // the severity always follows the CVSS score
        await context.Database.ExecuteSqlRawAsync(
            "UPDATE Cves SET Severity = CASE WHEN Cvss >= 9.0 THEN 'Critical' WHEN Cvss >= 7.0 THEN 'High' " +
            "WHEN Cvss >= 4.0 THEN 'Medium' ELSE 'Low' END");

        // CVEs (only when the table is empty)
        if (!await context.Cves.AnyAsync())
        {
            context.Cves.AddRange(
                // Latest CVEs
                new Cve { CveId = "CVE-2026-58115", Product = "Siemens SIMATIC IoT2050 Advanced", Severity = "Critical", Cvss = 10.0, Published = new DateTime(2026, 11, 3), Description = "Missing authentication allows remote code execution" },
                new Cve { CveId = "CVE-2026-111357", Product = "Ivanti Connect Secure", Severity = "High", Cvss = 8.8, Published = new DateTime(2026, 10, 30), Description = "Missing authentication allows privilege escalation" },
                new Cve { CveId = "CVE-2026-118527", Product = "Ivanti Connect Secure", Severity = "Medium", Cvss = 4.3, Published = new DateTime(2026, 10, 30), Description = "Predictable identifiers allow file upload" },
                new Cve { CveId = "CVE-2026-97229", Product = "GitLab CE / EE", Severity = "Critical", Cvss = 10.0, Published = new DateTime(2026, 10, 29), Description = "Integer overflow leads to remote code execution" },
                new Cve { CveId = "CVE-2026-76418", Product = "Cisco ASA and FTD", Severity = "High", Cvss = 8.6, Published = new DateTime(2026, 10, 29), Description = "Remote attacker can crash the firewall (DoS)" },
                new Cve { CveId = "CVE-2026-111497", Product = "Google Brotli", Severity = "Critical", Cvss = 9.8, Published = new DateTime(2026, 10, 27), Description = "Unchecked return value vulnerability" },
                // Major past CVEs
                new Cve { CveId = "CVE-2021-44228", Product = "Log4Shell", Severity = "Critical", Cvss = 10.0, Published = new DateTime(2021, 12, 10), Description = "Remote code execution in Apache Log4j", IsLatest = false, IsPast = true },
                new Cve { CveId = "CVE-2022-22965", Product = "Spring4Shell", Severity = "Critical", Cvss = 9.8, Published = new DateTime(2022, 4, 1), Description = "Remote code execution in Spring Framework", IsLatest = false, IsPast = true },
                new Cve { CveId = "CVE-2014-6271", Product = "Shellshock", Severity = "Critical", Cvss = 9.8, Published = new DateTime(2014, 9, 24), Description = "Command injection through GNU Bash", IsLatest = false, IsPast = true },
                new Cve { CveId = "CVE-2017-0144", Product = "EternalBlue", Severity = "High", Cvss = 8.1, Published = new DateTime(2017, 3, 14), Description = "Remote code execution in Microsoft SMBv1", IsLatest = false, IsPast = true },
                new Cve { CveId = "CVE-2023-44487", Product = "HTTP/2 Rapid Reset", Severity = "High", Cvss = 7.5, Published = new DateTime(2023, 10, 10), Description = "Denial of service against HTTP/2 servers", IsLatest = false, IsPast = true },
                new Cve { CveId = "CVE-2014-0160", Product = "Heartbleed", Severity = "High", Cvss = 7.5, Published = new DateTime(2014, 4, 7), Description = "Memory leak in OpenSSL", IsLatest = false, IsPast = true }
            );
            await context.SaveChangesAsync();
        }

        // the Admin role
        var roleManager = services.GetRequiredService<RoleManager<IdentityRole>>();
        if (!await roleManager.RoleExistsAsync("Admin"))
        {
            await roleManager.CreateAsync(new IdentityRole("Admin"));
        }

        // the admin account
        var userManager = services.GetRequiredService<UserManager<ApplicationUser>>();
        var admin = await userManager.FindByEmailAsync(AdminEmail);
        if (admin == null)
        {
            admin = new ApplicationUser
            {
                UserName = AdminEmail,
                Email = AdminEmail,
                FullName = "CVEWatch Admin",
                JobRole = "it"
            };
            var result = await userManager.CreateAsync(admin, AdminPassword);
            if (result.Succeeded)
            {
                await userManager.AddToRoleAsync(admin, "Admin");
            }
        }
    }
}
