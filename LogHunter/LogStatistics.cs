namespace LogHunter;

public class LogStatistics
{
    public int  TotalEvents { get; set; }
    public int  SuccessEvents { get; set; }
    public int  FailedEvents { get; set; }
    
    public Dictionary<string, int> IpChecks { get; set; } = new Dictionary<string, int>(); 
    
    
}