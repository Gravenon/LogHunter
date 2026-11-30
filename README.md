# LogHunter

A small .NET console tool that analyzes SSH `auth.log` files, detects brute-force activity and ranks every IP address by threat level.

<!-- Replace with a screenshot of your own output: put it in docs/screenshot.png -->
![LogHunter output](docs/screenshot.png)

## Features

- Parses syslog-style `auth.log` lines (`Failed password` and `Accepted password`)
- Detects brute-force activity per IP using a **sliding window**
- Two detection levels: a fast burst and a slow, sustained attack
- **Correlation:** flags a successful login that follows suspicious activity from the same IP
- **Threat level decay:** risk goes down gradually over time instead of resetting immediately
- Colored summary table in the console (Spectre.Console)

## How it works

### Detection rules

| Rule | Condition |
|---|---|
| Fast brute force | 5 or more failed attempts within 60 seconds |
| Sustained brute force | 30 or more failed attempts within 30 minutes |
| Correlated login | Successful login from the same IP within 2 hours after suspicious activity |

For every new failed attempt the tool looks backwards from that attempt and counts how many failures from the same IP fall inside the time window. The window moves forward with the log, so a burst is found wherever it happens in the file.

### Threat level

The threat level depends on how much time has passed since the last threat activity (a suspicious burst or a correlated login):

| Time since last threat activity | Threat level |
|---|---|
| Less than 7 days | High Risk |
| 7 to 14 days | Medium Risk |
| More than 14 days | Low Risk |

Why decay instead of an instant reset: an attacker may collect data slowly and come back later, so an administrator should keep an eye on a suspicious IP for weeks, not minutes. Time is measured relative to the newest entry in the log.

### Output columns

| Column | Meaning |
|---|---|
| Attempts | Total failed password attempts from the IP |
| Brute Force Detector | `Suspicious` if a brute-force pattern is active at the end of the log |
| Threat Level | High, Medium or Low, based on the decay rules above |
| Correlation | `Yes` if a successful login followed suspicious activity within 2 hours |

## Getting started

### Requirements

- [.NET SDK](https://dotnet.microsoft.com/download) (the version targeted in `LogHunter.csproj`)

### Run

```bash
git clone https://github.com/Gravenon/LogHunter.git
cd LogHunter
dotnet run --project LogHunter -- samples/test_auth.log
```

The only argument is the path to the log file. In Rider you can set it in **Run Configuration → Program arguments**.

## Sample data

`samples/test_auth.log` contains four test IPs from the private range `192.168.1.x`:

| IP | Scenario |
|---|---|
| 192.168.1.101 | 5 failures in 40 seconds (fast burst) |
| 192.168.1.102 | 30 failures over about 19 minutes, 40 seconds apart (sustained) |
| 192.168.1.103 | 5 failures in 40 seconds, then one more attempt 2 minutes later (burst that cooled down) |
| 192.168.1.104 | 30 failures, then one more attempt 31 minutes later (sustained, then a pause) |

The file was generated with a short script, so it contains no real addresses or user data.

## Limitations

- Only password authentication events are analyzed
- Log lines are expected in chronological order
- The syslog format has no year, so the current year is assumed
- Thresholds and time windows are constants in the code, not configuration

## Roadmap

- [ ] Threat level that takes severity into account, not only time
- [ ] Unit tests for the detection logic
- [ ] Configurable thresholds (JSON file or command-line options)
- [ ] More log patterns (`invalid user`, public key failures)
- [ ] Export report to JSON or CSV

## Tech stack

C# · .NET · [Spectre.Console](https://spectreconsole.net/)

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.