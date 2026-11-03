// See https://aka.ms/new-console-template for more information
using System;
using System.IO; 
    
Console.WriteLine("Hello, its a LogHunter v0.1\nWelcome to the LogHunter console app!\nI'm Ready To Work!\n");

string pathFile = @"/Users/dnitrijsburlakovs/RiderProjects/LogHunter/LogHunter/auth.log";

Dictionary<string, int> ipChecks = new Dictionary<string, int>();

int totalEvents;
int failedEvents = 0; 
int successEvents = 0;

string[] readLines = File.ReadAllLines(pathFile);

foreach (string line in readLines)
{
    Console.WriteLine(line);
    if(line.Contains("Failed password "))
    {
        failedEvents++;
        
        string[] parts = line.Split(' ');
        string ip = parts[parts.Length - 1];
        int failsCount = 1;

        if (!ipChecks.ContainsKey(ip))
        {
            ipChecks.Add(ip, failsCount);
        }
        else
        {
            if (ipChecks.TryGetValue(ip, out failsCount)) ipChecks[ip] =  failsCount + 1;
        }
    }
    else  if(line.Contains("Accepted password")) successEvents++;
}

totalEvents = readLines.Length;
Console.WriteLine($"\nTotal events: {totalEvents}\nSuccess Events: {successEvents}\nFailed Events: {failedEvents}");

Console.WriteLine("\nFailed attempts by IP:");
foreach (var ip in ipChecks)
{
    Console.WriteLine($"{ip.Key} : {ip.Value}");
}



