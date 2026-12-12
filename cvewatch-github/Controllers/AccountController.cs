using CveWatch.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace CveWatch.Controllers;

public class AccountController : Controller
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;

    public AccountController(UserManager<ApplicationUser> userManager, SignInManager<ApplicationUser> signInManager)
    {
        _userManager = userManager;
        _signInManager = signInManager;
    }

    // GET: Account (shows the cookies and session values, and the account details)
    public async Task<IActionResult> Index()
    {
        ViewBag.sessionId = HttpContext.Session.GetString("id");
        ViewBag.sessionUserName = HttpContext.Session.GetString("username");

        var user = await _userManager.GetUserAsync(User);
        return View(user);
    }

    // GET: Account/Signup
    public IActionResult Signup()
    {
        return View(new SignupViewModel());
    }

    // POST: Account/Signup (INSERT a new user)
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Signup(SignupViewModel model)
    {
        if (ModelState.IsValid)
        {
            var user = new ApplicationUser
            {
                UserName = model.Email,
                Email = model.Email,
                FullName = model.FullName.Trim(),
                Software = model.Software,
                JobRole = model.Role,
                WantsAlerts = model.Alerts
            };

            var result = await _userManager.CreateAsync(user, model.Password);
            if (result.Succeeded)
            {
                TempData["Message"] = "Account created successfully! You can now log in.";
                return RedirectToAction("Login");
            }

            // for example: weak password, or this email is already registered
            // a taken email is reported twice (as username and as email), so it is shown once
            var emailTaken = result.Errors.Any(e => e.Code == "DuplicateEmail");
            foreach (var error in result.Errors)
            {
                if (emailTaken && error.Code == "DuplicateUserName")
                {
                    continue;
                }
                ModelState.AddModelError("", error.Description);
            }
        }
        model.Password = "";
        model.Confirm = "";
        return View(model);
    }

    // GET: Account/Login
    public IActionResult Login(string returnUrl)
    {
        ViewData["ReturnUrl"] = returnUrl;
        return View(new LoginViewModel());
    }

    // POST: Account/Login (starts the session)
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(LoginViewModel model, string returnUrl)
    {
        if (ModelState.IsValid)
        {
            // "Remember me" makes the login cookie last after the browser is closed
            var result = await _signInManager.PasswordSignInAsync(model.Email, model.Password, model.Remember, false);
            if (result.Succeeded)
            {
                HttpContext.Session.SetString("username", model.Email);

                if (string.IsNullOrEmpty(returnUrl) == false)
                {
                    if (Url.IsLocalUrl(returnUrl))
                    {
                        return LocalRedirect(returnUrl);
                    }
                }
                var user = await _userManager.FindByEmailAsync(model.Email);
                var shownName = model.Email;
                if (user != null)
                {
                    shownName = user.FullName;
                }
                TempData["Message"] = "Welcome back, " + shownName + "!";
                return RedirectToAction("Index", "Home");
            }
            ModelState.AddModelError("", "Wrong email or password.");
        }
        ViewData["ReturnUrl"] = returnUrl;
        model.Password = "";
        return View(model);
    }

    // POST: Account/Logout (ends the session)
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await _signInManager.SignOutAsync();
        HttpContext.Session.Clear();
        TempData["Message"] = "You have logged out.";
        return RedirectToAction("Index", "Home");
    }

    // shown when a normal user opens an admin-only page
    public IActionResult AccessDenied()
    {
        return View();
    }
}
