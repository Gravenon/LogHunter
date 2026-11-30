namespace LogHunter;

public class IpSecurityInfo
{
    public int FailedAttempts { get; set; }
    public List<DateTime> FailedTimestamps { get; set; } = new();
    public List<DateTime> SuccessfulTimestamps { get; set; } = new();

    public DateTime? LastSuspiciousActivity { get; set; }
    public DateTime? LastSuccessfulLogin { get; set; }
    public DateTime? LastThreatActivity { get; set; }
    
    public bool HighRiskDetected { get; set; }
    public bool MediumRiskDetected { get; set; }
    public string ThreatLevel { get; set; } = "Low Risk";
}