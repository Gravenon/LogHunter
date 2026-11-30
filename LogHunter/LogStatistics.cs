namespace LogHunter;


public class LogStatistics
{
    public int  TotalEvents { get; set; }
    public int  SuccessEvents { get; set; }
    public int  FailedEvents { get; set; }
    
    public DateTime LastLogTime { get; set; }
    
    public Dictionary<string, IpSecurityInfo> IpChecks { get; set; } = new Dictionary<string, IpSecurityInfo>(); 
}