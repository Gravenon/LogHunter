using LogHunter;
using System.Net;

Console.WriteLine("Hello, its a LogHunter v0.2\nWelcome to the LogHunter console app!\nI'm Ready To Work!\n");

string pathFile = @"/Users/dnitrijsburlakovs/RiderProjects/LogHunter/LogHunter/auth.log"; 
const int threshold = 5;

string[] lines = ReadLogFile(pathFile);
var stats = ProcessLogs(lines);
PrintSummary(stats);


static string[] ReadLogFile(string filename)
{
    try
    {
        string[] readLines = File.ReadAllLines(filename);
        return readLines;
    }
    catch (Exception ex)
    {
        Console.WriteLine("Error: " + ex.Message);
    }
    return Array.Empty<string>();
}

static LogStatistics ProcessLogs(string[] readLines)
{
    var stats = new LogStatistics();
    foreach (string line in readLines)
    {
        Console.WriteLine(PrintLog(line));
        if(!string.IsNullOrWhiteSpace(line)) stats.TotalEvents++;
        
        if(line.Contains("Failed password "))
        {
            stats.FailedEvents++;

            string? ip = ExtractIp(line);
            DateTime date = ExtractDate(line);
            
            if (string.IsNullOrWhiteSpace(ip))
                continue;
            
            IpSecurityInfo? ipInfo = GetIpInfo(ip, stats.IpChecks);
            
            if(ipInfo == null)
                continue;
            
            ipInfo.FailedAttempts++;
            ipInfo.FailedTimestamps.Add(date);
            
        }
        else  if(line.Contains("Accepted password"))
        {
            stats.SuccessEvents++;

            string? ip = ExtractIp(line);
            DateTime date = ExtractDate(line);
            
            if (string.IsNullOrWhiteSpace(ip))
                continue;
            
            IpSecurityInfo? ipInfo = GetIpInfo(ip, stats.IpChecks);
            
            if(ipInfo == null)
                continue;

            ipInfo.SuccessfulTimestamps.Add(date);
            ipInfo.LastSuccessfulLogin = date;
            
        }
    }
    
    return stats;
}

static void PrintSummary(LogStatistics result )
{
    Console.WriteLine($"\nTotal events: {result.TotalEvents}\nSuccess Events: {result.SuccessEvents}\nFailed Events: {result.FailedEvents}");
    Console.WriteLine("\nFailed attempts by IP:");
    Console.WriteLine("IP address\tAttempts\tBrute Force Detector\tThreat Level\tCorrelation");
    
    AnalyzeIPs(result.IpChecks, threshold);
}

static void AnalyzeIPs(Dictionary<string, IpSecurityInfo> ipChecks,  int threshold)
{
    const int mediumThreshold = 30;
    const int mediumWindowSeconds = 1800;
    
    foreach (var ip in ipChecks)            //todo change level risk and danger status
    {
        string status;
        
            if (DetectBruteForce(ip.Value.FailedTimestamps, threshold)) 
                status = "Suspicious";
            else 
                status = "Normal";
        
        
        // todo Update Threat Level 
        /*
        FailedAttempts    Number of failed attempts
        LastSuspiciousActivity    Time of the last suspicious event
        LastSuccessfulLogin    Time of the last successful login
        ThreatLevel    Current threat level
        IpAttempts    Timeline of failed attempts

        May Be save  in a separate file            
         */
        
        
        string  levelRisk;
        bool highRisk = DetectBruteForce(ip.Value.FailedTimestamps, threshold);
        bool mediumRisk = DetectBruteForce(ip.Value.FailedTimestamps, mediumThreshold, mediumWindowSeconds);
        bool correlatedLogin = false;

        if ((highRisk || mediumRisk) && ip.Value.FailedTimestamps.Count > 0 && ip.Value.LastSuspiciousActivity == null)
            ip.Value.LastSuspiciousActivity = ip.Value.FailedTimestamps.Last();

        if (ip.Value.LastSuspiciousActivity != null && ip.Value.LastSuccessfulLogin != null)
        {
            TimeSpan difference = ip.Value.LastSuccessfulLogin.Value - ip.Value.LastSuspiciousActivity.Value;
            if (difference > TimeSpan.Zero && difference <= TimeSpan.FromHours(2))
                correlatedLogin = true;
            
        }
        
        if (highRisk || correlatedLogin) levelRisk = "High Risk";
        else if (mediumRisk) levelRisk = "Medium Risk";
        else levelRisk = "Low Risk";
    
        Console.WriteLine($"{ip.Key}\t{ip.Value.FailedAttempts}\t\t{status}\t\t\t\t{levelRisk}\t\t{correlatedLogin}");
    }
}


static bool DetectBruteForce(List<DateTime> attempts, int threshold, int windowSeconds = 60)
{
    for (int i = 0; i < attempts.Count; i++)
    {
        DateTime windowsStart = attempts[i];
        int count = 0;
        
        for (int j = i; j < attempts.Count; j++)
        { 
            TimeSpan diff = attempts[j] - windowsStart; 
            if (diff.TotalSeconds >= windowSeconds) 
                break; 
            
            count++;
        }
        
        if(count >= threshold)
            return true;
    }
    
    return false;
}


static string PrintLog(string line)
{
    return line;
}

static string? ExtractIp(string line)
{ 
    string? ip = null;
    
    string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    
    for (int i = 0; i < parts.Length; i++)
    {
        if (parts[i] == "from" && i + 1 < parts.Length )
        {
            ip = parts[i + 1];
            break;
        }
    }
    
    return ip;
}

static DateTime ExtractDate(string line)
{ 
    string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    string dateString =  $"{parts[0]} {parts[1]} 2026 {parts[2]}"; 
    
    return DateTime.Parse(dateString);
}

static IpSecurityInfo? GetIpInfo(string ip, Dictionary<string, IpSecurityInfo> ipChecks)
{
    if (IPAddress.TryParse(ip, out IPAddress _))
    {
        if (!ipChecks.ContainsKey(ip))
        {
            ipChecks.Add(ip, new IpSecurityInfo());
        }
        return ipChecks[ip];
    }
    
    return null;
}