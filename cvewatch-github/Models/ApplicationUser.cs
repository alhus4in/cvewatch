using Microsoft.AspNetCore.Identity;

namespace CveWatch.Models;

// A registered user. Email, password hash and role come from IdentityUser.
public class ApplicationUser : IdentityUser
{
    public string FullName { get; set; }
    public string Software { get; set; }
    public string JobRole { get; set; }   // "student" or "it"
    public bool WantsAlerts { get; set; }
}
