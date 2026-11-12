using System;
using System.IO;
using LogHunter;
using System.Net;

Console.WriteLine("Hello, its a LogHunter v0.1\nWelcome to the LogHunter console app!\nI'm Ready To Work!\n");

string pathFile = @"/Users/dnitrijsburlakovs/RiderProjects/LogHunter/LogHunter/auth.log"; 
const int threshold = 5;

string[] lines = ReadLogFile(pathFile);
var stats = ProcessLogs(lines);
PrintSummary(stats);

// string dateString = "Oct 21 2026 18:30:01";
// DateTime dateTime = DateTime.Parse(dateString);
//
//Console.WriteLine($"Date : {date}");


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
    
    Dictionary<string, List<DateTime>> ipAttempts = new Dictionary<string, List<DateTime>>();
    
    foreach (string line in readLines)
    {
        Console.WriteLine(PrintLog(line));
        if(!string.IsNullOrWhiteSpace(line)) stats.TotalEvents++;
        
        if(line.Contains("Failed password "))
        {
            stats.FailedEvents++;

            string? ip = null;
            string dateString;
        
            string[] parts = line.Split(' ');
            
            dateString =  $"{parts[0]} {parts[1]} 2026 {parts[2]}";
            DateTime date =  DateTime.Parse(dateString);
            
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "from" && i + 1 < parts.Length )
                {
                    ip = parts[i + 1];
                    break;
                }
            }
            
            if (string.IsNullOrWhiteSpace(ip))
            {
                continue;
            }
            
            int failsCount = 1;

            if (IPAddress.TryParse(ip, out IPAddress ipAddress))
            {
                if (!stats.IpChecks.ContainsKey(ip))
                {
                    stats.IpChecks.Add(ip, failsCount);
                    ipAttempts.Add(ip, new List<DateTime>{date});
                }
                else
                {
                    if (stats.IpChecks.TryGetValue(ip, out failsCount)) stats.IpChecks[ip] = failsCount + 1;
                    if (ipAttempts.ContainsKey(ip)) ipAttempts[ip].Add(date);
                }
            }
        }
        else  if(line.Contains("Accepted password")) stats.SuccessEvents++;
    }
    
    
    // Temp Cods
    
    foreach (var ip in ipAttempts)
    {
        Console.WriteLine($"\nIP: {ip.Key}");

        foreach (var date in ip.Value)
        {
            Console.WriteLine(date);
        }
    }
    
    
    
    return stats;
}

static void PrintSummary(LogStatistics result )
{
    Console.WriteLine($"\nTotal events: {result.TotalEvents}\nSuccess Events: {result.SuccessEvents}\nFailed Events: {result.FailedEvents}");
    Console.WriteLine("\nFailed attempts by IP:");
    Console.WriteLine("IP address\tAttempts\tStatus\t\tLevel Risk");
    
    AnalyzeIPs(result.IpChecks, threshold);
}

static void AnalyzeIPs(Dictionary<string, int> ipChecks, int  threshold)
{
    string status, levelRisk;
    foreach (var ip in ipChecks)            //todo change level risk and danger status
    {
        if (ip.Value >= threshold) status = "Suspicious";
        else status = "Normal";
    
        bool highRisk = ip.Value >= threshold;
        bool mediumRisk = ip.Value > 3 && ip.Value < threshold ;

        if (highRisk) levelRisk = "High Risk";
        else if (mediumRisk) levelRisk = "Medium Risk";
        else levelRisk = "Low Risk";
    
        Console.WriteLine($"{ip.Key}\t{ip.Value}\t\t{status}\t\t{levelRisk}");
    }
}


static string PrintLog(string line)
{
    return line;
}
