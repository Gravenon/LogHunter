using LogHunter;
using System.Net;
using Spectre.Console;
using System.Globalization;

Console.WriteLine("Hello, its a LogHunter v0.3\nWelcome to the LogHunter console app!\nI'm Ready To Work!\n");

const int threshold = 5;

if (args.Length == 0)
{
    Console.WriteLine("Usage: LogHunter <path-to-log>");
    return;
}

string pathFile  = args[0];

string[] lines = ReadLogFile(pathFile);
var stats = ProcessLogs(lines);

UpdateThreatLevels(stats.IpChecks, stats.LastLogTime);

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
    
    const int mediumThreshold = 30;
    const int mediumWindowSeconds = 1800;
    
    foreach (string line in readLines)
    {
        if(!string.IsNullOrWhiteSpace(line)) stats.TotalEvents++;
        
        if(line.Contains("Failed password "))
        {
            stats.FailedEvents++;

            string? ip = ExtractIp(line);
            DateTime date = ExtractDate(line);
            
            if(date > stats.LastLogTime) stats.LastLogTime = date;
            
            if (string.IsNullOrWhiteSpace(ip))
                continue;
            
            IpSecurityInfo? ipInfo = GetIpInfo(ip, stats.IpChecks);
            
            if(ipInfo == null)
                continue;
            
            ipInfo.FailedAttempts++;
            ipInfo.FailedTimestamps.Add(date);
            
            bool detectCheck = DetectBruteForce(ipInfo.FailedTimestamps, threshold);
            if (detectCheck)
            {
                ipInfo.HighRiskDetected = true;
                ipInfo.LastSuspiciousActivity =  date;
                ipInfo.LastThreatActivity = date;
            }
            else
            {
                ipInfo.HighRiskDetected = false;
            }

            bool mediumDetectCheck = DetectBruteForce(ipInfo.FailedTimestamps, mediumThreshold, mediumWindowSeconds);
            if (mediumDetectCheck)
            {
                ipInfo.MediumRiskDetected = true;
                ipInfo.LastSuspiciousActivity = date;
                ipInfo.LastThreatActivity = date;
            }
            else
            {
                ipInfo.MediumRiskDetected = false;
            }
            
        }
        else  if(line.Contains("Accepted password"))
        {
            stats.SuccessEvents++;

            string? ip = ExtractIp(line);
            DateTime date = ExtractDate(line);
            
            if(date > stats.LastLogTime) stats.LastLogTime = date;
            
            if (string.IsNullOrWhiteSpace(ip))
                continue;
            
            IpSecurityInfo? ipInfo = GetIpInfo(ip, stats.IpChecks);
            
            if(ipInfo == null)
                continue;
            
            ipInfo.SuccessfulTimestamps.Add(date);
            ipInfo.LastSuccessfulLogin = date;

            if (ipInfo.LastSuspiciousActivity != null)
            {
                TimeSpan difference = date.Subtract(ipInfo.LastSuspiciousActivity.Value);
                if (difference > TimeSpan.Zero && difference <= TimeSpan.FromHours(2))
                {
                    ipInfo.LastThreatActivity = date;
                }
            }
            
        }
    }
    
    return stats;
}

static bool DetectBruteForce(List<DateTime> attempts, int threshold, int windowSeconds = 60)
{
    if (attempts.Count == 0) return false;
    
    DateTime lastAttempt = attempts[^1];
    int count = 0;
    
    for (int i = attempts.Count - 1 ; i >= 0; i--)
    {
        TimeSpan diff = lastAttempt - attempts[i]; 
        if (diff.TotalSeconds >= windowSeconds) 
            break; 
            
        count++;
    }
    
    return count >= threshold;
}

static void PrintSummary(LogStatistics result)
{
    Console.WriteLine($"\nTotal events: {result.TotalEvents}\nSuccess Events: {result.SuccessEvents}\nFailed Events: {result.FailedEvents}\n");

    var table = new Table().Border(TableBorder.Rounded).Title("Failed attempts by IP");

    table.AddColumn("IP address");
    table.AddColumn(new TableColumn("Attempts").RightAligned());
    table.AddColumn("Brute Force Detector");
    table.AddColumn("Threat Level");
    table.AddColumn("Correlation");

    foreach (var entry in result.IpChecks)
    {
        var (status, levelRisk, correlatedLogin) = EvaluateIp(entry.Value);

        string statusColor = status == "Suspicious" ? "red" : "green";
        string riskColor = levelRisk switch
        {
            "High Risk"   => "red",
            "Medium Risk" => "yellow",
            _             => "green"
        };
        string correlationText = correlatedLogin ? "[red]Yes[/]" : "No";

        table.AddRow(
            entry.Key,
            entry.Value.FailedAttempts.ToString(),
            $"[{statusColor}]{status}[/]",
            $"[{riskColor}]{levelRisk}[/]",
            correlationText);
    }

    AnsiConsole.Write(table);
}

static (string Status, string LevelRisk, bool CorrelatedLogin) EvaluateIp(IpSecurityInfo info)
{
    bool correlatedLogin = false;
    if (info.LastSuspiciousActivity != null && info.LastSuccessfulLogin != null)
    {
        TimeSpan difference = info.LastSuccessfulLogin.Value - info.LastSuspiciousActivity.Value;
        correlatedLogin = difference > TimeSpan.Zero && difference <= TimeSpan.FromHours(2);
    }

    string status = info.HighRiskDetected || info.MediumRiskDetected ? "Suspicious" : "Normal";

    string levelRisk = info.ThreatLevel;
    
    return (status, levelRisk, correlatedLogin);
}

static void UpdateThreatLevel(IpSecurityInfo info, DateTime now)
{
    if(info.LastThreatActivity == null) return;

    TimeSpan elapsed = now -  info.LastThreatActivity.Value;

    if (elapsed.TotalDays < 7)
    {
        info.ThreatLevel = "High Risk";
    }
    else if (elapsed.TotalDays < 14)
    {
        info.ThreatLevel = "Medium Risk";
    }
    else
    {
        info.ThreatLevel = "Low Risk";
    }
}

static void UpdateThreatLevels(Dictionary<string, IpSecurityInfo> ipChecks,  DateTime now)
{
    foreach (var entry in ipChecks)
    {
        UpdateThreatLevel(entry.Value, now);
    }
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
    
    /*
     *  string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
          if (parts.Length < 3) return null;

          string s = $"{parts[0]} {parts[1]} {DateTime.Now.Year} {parts[2]}";
          return DateTime.TryParseExact(s, "MMM d yyyy HH:mm:ss",
              CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
     */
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
