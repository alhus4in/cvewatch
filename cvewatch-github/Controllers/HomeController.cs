using CveWatch.Data;
using CveWatch.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace CveWatch.Controllers;

public class HomeController : Controller
{
    private readonly ApplicationDbContext _context;
    private readonly UserManager<ApplicationUser> _userManager;

    public HomeController(ApplicationDbContext context, UserManager<ApplicationUser> userManager)
    {
        _context = context;
        _userManager = userManager;
    }

    // GET: / (shows every CVE)
    public async Task<IActionResult> Index()
    {
        SaveVisitor();
        return View(await BuildPage(""));
    }

    // GET: Home/ShowSearchFormResult?SearchCve=log (the search box on the Home page)
    public async Task<IActionResult> ShowSearchFormResult(string SearchCve)
    {
        SaveVisitor();
        return View("Index", await BuildPage(SearchCve));
    }

    public IActionResult About()
    {
        return View();
    }

    public IActionResult Error()
    {
        return View();
    }

    // Reads the CVEs from the database. The search looks in the CVE ID, product and description.
    private async Task<HomeViewModel> BuildPage(string search)
    {
        var query = _context.Cves.AsQueryable();

        if (string.IsNullOrWhiteSpace(search))
        {
            search = "";
        }
        else
        {
            search = search.Trim();
            query = query.Where(c => c.CveId.Contains(search) || c.Product.Contains(search) || c.Description.Contains(search));
        }

        var found = await query.OrderByDescending(c => c.Published).ThenBy(c => c.Id).ToListAsync();

        var page = new HomeViewModel();
        page.Search = search;

        // the greeting on the Home page uses the name, not the email
        page.UserName = "";
        if (User.Identity.IsAuthenticated)
        {
            var me = await _userManager.GetUserAsync(User);
            if (me != null)
            {
                page.UserName = me.FullName;
            }
        }
        page.Latest = found.Where(c => c.IsLatest == true).ToList();
        page.Past = found.Where(c => c.IsPast == true).OrderBy(c => c.Id).ToList();

        // the stat boxes always count the whole table, not only the search results
        page.Total = await _context.Cves.CountAsync();
        page.Critical = await _context.Cves.CountAsync(c => c.Severity == "Critical");
        page.High = await _context.Cves.CountAsync(c => c.Severity == "High");
        page.Medium = await _context.Cves.CountAsync(c => c.Severity == "Medium");
        page.LastUpdated = await _context.Cves.MaxAsync(c => (DateTime?)c.Published);
        return page;
    }

    // COOKIES and SESSIONS: remember who is visiting (shown on the Account page)
    private void SaveVisitor()
    {
        // session id: made once, then kept until the session ends
        if (HttpContext.Session.GetString("id") == null)
        {
            HttpContext.Session.SetString("id", Guid.NewGuid().ToString());
        }

        if (User.Identity.IsAuthenticated)
        {
            HttpContext.Session.SetString("username", User.Identity.Name);
            SetCookie("userName", User.Identity.Name);
        }
        else
        {
            HttpContext.Session.SetString("username", "guest");
            SetCookie("userName", "guest");
        }
        SetCookie("browserName", Request.Headers["User-Agent"].ToString());
    }

    private void SetCookie(string name, string value)
    {
        var options = new CookieOptions
        {
            Expires = DateTime.Now.AddDays(15),   // the cookie lasts 15 days
            HttpOnly = true,                      // JavaScript cannot read it
            Secure = true,                        // only sent over https
            SameSite = SameSiteMode.Strict        // not sent from other sites
        };
        Response.Cookies.Append(name, value, options);
    }
}
