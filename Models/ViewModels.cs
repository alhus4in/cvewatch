using System.ComponentModel.DataAnnotations;

namespace CveWatch.Models;

// Everything the Home page needs
public class HomeViewModel
{
    public List<Cve> Latest { get; set; }
    public List<Cve> Past { get; set; }
    public int Total { get; set; }
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public DateTime? LastUpdated { get; set; }
    public string Search { get; set; }
    public string UserName { get; set; }   // full name of the signed-in user (empty for visitors)
}

// Fields of the Sign up form (the names match the name="" of each input)
public class SignupViewModel
{
    [Required(ErrorMessage = "Name is required.")]
    [StringLength(100, MinimumLength = 3, ErrorMessage = "Name must be at least 3 characters.")]
    [RegularExpression(@"^[^0-9]*$", ErrorMessage = "Name cannot contain numbers.")]
    public string FullName { get; set; }

    [Required(ErrorMessage = "Email is required.")]
    [EmailAddress(ErrorMessage = "Enter a valid email like name@example.com.")]
    public string Email { get; set; }

    [Required(ErrorMessage = "Password is required.")]
    public string Password { get; set; }

    [Required(ErrorMessage = "Please confirm your password.")]
    [Compare("Password", ErrorMessage = "Passwords do not match.")]
    public string Confirm { get; set; }

    [StringLength(50)]
    public string Software { get; set; }

    [RegularExpression("^(student|it)$", ErrorMessage = "Choose student or IT staff.")]
    public string Role { get; set; } = "student";

    public bool Alerts { get; set; }
}

// Fields of the Login form
public class LoginViewModel
{
    [Required(ErrorMessage = "Email is required.")]
    public string Email { get; set; }

    [Required(ErrorMessage = "Password is required.")]
    public string Password { get; set; }

    public bool Remember { get; set; }
}
