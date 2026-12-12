using CveWatch.Data;
using CveWatch.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace CveWatch.Controllers;

// Add, edit and delete CVEs. Only the Admin account can open these pages.
[Authorize(Roles = "Admin")]
public class CvesController : Controller
{
    private readonly ApplicationDbContext _context;

    public CvesController(ApplicationDbContext context)
    {
        _context = context;
    }

    // GET: Cves/Create
    public IActionResult Create()
    {
        var cve = new Cve();
        cve.Published = DateTime.Today;
        cve.Cvss = 5.0;
        return View(cve);
    }

    // POST: Cves/Create (INSERT)
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Create([Bind("CveId,Product,Cvss,Published,Description,IsLatest,IsPast")] Cve cve)
    {
        if (ModelState.IsValid)
        {
            cve.CveId = cve.CveId.Trim().ToUpper();
            cve.Severity = Cve.SeverityFor(cve.Cvss);
            if (await CheckCve(cve))
            {
                _context.Add(cve);
                await _context.SaveChangesAsync();
                TempData["Message"] = cve.CveId + " was added.";
                return RedirectToAction("Index", "Home");
            }
        }
        return View(cve);
    }

    // GET: Cves/Edit/5
    public async Task<IActionResult> Edit(int? id)
    {
        if (id == null)
        {
            return NotFound();
        }
        var cve = await _context.Cves.FindAsync(id);
        if (cve == null)
        {
            return NotFound();
        }
        return View(cve);
    }

    // POST: Cves/Edit/5 (UPDATE)
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Edit(int id, [Bind("Id,CveId,Product,Cvss,Published,Description,IsLatest,IsPast")] Cve cve)
    {
        if (id != cve.Id)
        {
            return NotFound();
        }
        var saved = await _context.Cves.FindAsync(id);
        if (saved == null)
        {
            return NotFound();
        }

        if (ModelState.IsValid)
        {
            cve.CveId = cve.CveId.Trim().ToUpper();
            if (await CheckCve(cve))
            {
                saved.CveId = cve.CveId;
                saved.Product = cve.Product;
                saved.Severity = Cve.SeverityFor(cve.Cvss);
                saved.Cvss = cve.Cvss;
                saved.Published = cve.Published;
                saved.Description = cve.Description;
                saved.IsLatest = cve.IsLatest;
                saved.IsPast = cve.IsPast;
                await _context.SaveChangesAsync();
                TempData["Message"] = cve.CveId + " was updated.";
                return RedirectToAction("Index", "Home");
            }
        }
        return View(cve);
    }

    // GET: Cves/Delete/5 (asks "are you sure?")
    public async Task<IActionResult> Delete(int? id)
    {
        if (id == null)
        {
            return NotFound();
        }
        var cve = await _context.Cves.FirstOrDefaultAsync(c => c.Id == id);
        if (cve == null)
        {
            return NotFound();
        }
        return View(cve);
    }

    // POST: Cves/Delete/5 (DELETE)
    [HttpPost, ActionName("Delete")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteConfirmed(int id)
    {
        var cve = await _context.Cves.FindAsync(id);
        if (cve != null)
        {
            _context.Cves.Remove(cve);
            await _context.SaveChangesAsync();
            TempData["Message"] = cve.CveId + " was deleted.";
        }
        return RedirectToAction("Index", "Home");
    }

    // Checks the rules the attributes cannot: no duplicate CVE ID and at least one table
    private async Task<bool> CheckCve(Cve cve)
    {
        var ok = true;

        if (cve.IsLatest == false)
        {
            if (cve.IsPast == false)
            {
                ModelState.AddModelError("IsLatest", "Choose at least one table.");
                ok = false;
            }
        }

        var duplicate = await _context.Cves.AnyAsync(c => c.CveId == cve.CveId && c.Id != cve.Id);
        if (duplicate)
        {
            ModelState.AddModelError("CveId", "This CVE ID is already in the list.");
            ok = false;
        }
        return ok;
    }
}
