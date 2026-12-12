# CVEWatch (CPIS 358, Assignment 3)

ASP.NET Core MVC (.NET 8) + SQL Server Express + Identity.

## Run it
1. Install Visual Studio 2022 (ASP.NET and web development workload) and SQL Server 2022 Express.
2. Open `CveWatch.csproj` in Visual Studio and press F5.
3. The first run creates the `CveWatchDb` database, the 12 CVEs and the admin account.

If your SQL Server instance is not `localhost\SQLEXPRESS`, change `DefaultConnection` in `appsettings.json`.

## Demo admin account
- Email: `admin@cvewatch.com`
- Password: `CveWatch2026`

Only the admin can add, edit and delete CVEs. Everyone who signs up is a normal user.

## Where each requirement is
| Requirement | Where |
|---|---|
| Forms | `AccountController` (Signup, Login), `HomeController.ShowSearchFormResult`, `CvesController` |
| Insert | `AccountController.Signup`, `CvesController.Create` |
| Retrieve / search | `HomeController.BuildPage` |
| Update / delete | `CvesController.Edit`, `CvesController.DeleteConfirmed` |
| Cookies | `HomeController.SetCookie`, Login "Remember me" |
| Sessions | `Program.cs` (AddSession), `HomeController.SaveVisitor`, `AccountController` |
