using System.ComponentModel.DataAnnotations;

namespace CveWatch.Models;

// One row of the Cves table
public class Cve
{
    public int Id { get; set; }

    [Required(ErrorMessage = "CVE ID is required.")]
    [RegularExpression(@"^[Cc][Vv][Ee]-\d{4}-\d{4,}$", ErrorMessage = "Use the format CVE-YEAR-NUMBER, like CVE-2026-12345.")]
    [Display(Name = "CVE ID")]
    public string CveId { get; set; }

    // the product name, or the nickname for a major past CVE (e.g. Log4Shell)
    [Required(ErrorMessage = "Product is required.")]
    [StringLength(100)]
    [Display(Name = "Product / Name")]
    public string Product { get; set; }

    // set automatically from the CVSS score (see SeverityFor), never typed in
    public string Severity { get; set; }

    [Range(0.1, 10.0, ErrorMessage = "CVSS must be between 0.1 and 10.")]
    [Display(Name = "CVSS score")]
    public double Cvss { get; set; }

    [DataType(DataType.Date)]
    [Display(Name = "Date")]
    public DateTime Published { get; set; }

    [Required(ErrorMessage = "Description is required.")]
    [StringLength(300)]
    public string Description { get; set; }

    // the same levels as the Severity guide on the Home page
    public static string SeverityFor(double cvss)
    {
        if (cvss >= 9.0)
        {
            return "Critical";
        }
        if (cvss >= 7.0)
        {
            return "High";
        }
        if (cvss >= 4.0)
        {
            return "Medium";
        }
        return "Low";
    }

    // the Home page tables: a CVE can be in the Latest table, the Major past table, or both
    [Display(Name = "Latest CVEs")]
    public bool IsLatest { get; set; } = true;

    [Display(Name = "Major past CVEs")]
    public bool IsPast { get; set; }
}
