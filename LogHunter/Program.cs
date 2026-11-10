// See https://aka.ms/new-console-template for more information
using System;
using System.IO;
using LogHunter;

Console.WriteLine("Hello, its a LogHunter v0.1\nWelcome to the LogHunter console app!\nI'm Ready To Work!\n");

string pathFile = @"/Users/dnitrijsburlakovs/RiderProjects/LogHunter/LogHunter/auth.log";
const int threshold = 5;

string[] lines = ReadLogFile(pathFile);
var stats = ProcessLog(lines);
PrintSummary(stats);


static string[] ReadLogFile(string filename)
{
    string[] readLines = File.ReadAllLines(filename);
    return readLines;
}

static LogStatistics ProcessLog(string[] readLines)
{
    var stats = new LogStatistics();
    
    foreach (string line in readLines)
    {
        // Console.WriteLine(line);
        if(!string.IsNullOrWhiteSpace(line)) stats.TotalEvents++;
        
        if(line.Contains("Failed password "))
        {
            stats.FailedEvents++;
        
            string[] parts = line.Split(' ');
            string ip = parts[parts.Length - 1];
            int failsCount = 1;

            if (!stats.IpChecks.ContainsKey(ip))
            {
                stats.IpChecks.Add(ip, failsCount);
            }
            else
            {
                if (stats.IpChecks.TryGetValue(ip, out failsCount)) stats.IpChecks[ip] =  failsCount + 1;
            }
        }
        else  if(line.Contains("Accepted password")) stats.SuccessEvents++;
    }
    return stats;
}

static void PrintSummary(LogStatistics result )
{
    Console.WriteLine($"\nTotal events: {result.TotalEvents}\nSuccess Events: {result.SuccessEvents}\nFailed Events: {result.FailedEvents}");
    
    Console.WriteLine("\nFailed attempts by IP:");
    Console.WriteLine("IP address\tAttempts\tStatus\t\tLevel Risk");
    
    AnalyzeIPs(result.IpChecks);
}

static void AnalyzeIPs(Dictionary<string, int> ipChecks)
{
    string status, levelRisk;
    foreach (var ip in ipChecks)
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
