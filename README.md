
# Mini-SOC – Security Monitoring & Threat Detection System

A lightweight Security Operations Center (SOC) monitoring tool built with Python. It analyzes Linux SSH authentication logs, detects suspicious authentication patterns, and generates structured JSON security alerts.

## Project Overview

Mini-SOC simulates a basic SIEM detection workflow by collecting authentication events, analyzing suspicious behavior, and generating actionable security alerts.

The project focuses on two common SSH attack patterns:

- **Brute Force:** Repeated failed authentication attempts against the same username from a single IP address.
- **Password Spraying:** Failed authentication attempts against multiple usernames from a single IP address within a defined time window.

## Features

- Linux SSH authentication log parsing.
- Support for ISO and Syslog timestamps.
- IPv4 address validation.
- Detection of SSH brute-force activity.
- Detection of SSH password-spraying activity.
- Configurable detection thresholds and time windows.
- Successful-login correlation.
- Alert severity classification.
- Unique alert IDs.
- Evidence collection and investigation recommendations.
- JSON report generation.
- Automated unit tests.

## Project Architecture

```text
mini-soc-starter/
│
├── minisoc/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── parser.py
│   └── detector.py
│
├── sample_data/
│   └── auth.log
│
├── reports/
│   └── .gitkeep
│
├── tests/
│   ├── test_parser.py
│   └── test_detector.py
│
├── docs/
│   └── incident-response-playbook.md
│
├── README.md
├── requirements.txt
└── .gitignore
```

## Requirements

- Python 3.10 or newer.
- No external Python packages are required for the current implementation.

## Installation

Clone the repository:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd mini-soc-starter
```

No external dependencies are currently required.

## Usage

Run the tool with the sample authentication log:

```bash
python -m minisoc --input sample_data/auth.log
```

### Custom Detection Threshold

Set the minimum number of failed attempts:

```bash
python -m minisoc --input sample_data/auth.log --threshold 5
```

### Custom Detection Window

Set the detection window in minutes:

```bash
python -m minisoc --input sample_data/auth.log --window 10
```

### Custom Output Path

```bash
python -m minisoc --input sample_data/auth.log --output reports/custom_alerts.json
```

### Command Help

```bash
python -m minisoc --help
```

## Detection Rules

| Rule ID | Detection | Default Threshold |
|---|---|---|
| SSH-BRUTE-FORCE-001 | Repeated failed attempts against the same username | 5 attempts |
| SSH-PASSWORD-SPRAY-001 | Failed attempts against multiple distinct usernames | 5 usernames |

The default detection window is 10 minutes.

## Alert Structure

Each generated alert contains:

- `alert_id`: Unique alert identifier.
- `rule_id`: Detection rule identifier.
- `title`: Alert description.
- `severity`: MEDIUM or HIGH.
- `source_ip`: Source IP address.
- `failed_attempts`: Number of matched failed events.
- `usernames`: Targeted usernames.
- `created_at`: Alert generation timestamp in UTC.
- `evidence`: Supporting detection information.
- `recommendation`: Suggested investigation action.

A successful login from the same source IP within the configured correlation window raises the alert severity to HIGH.

This correlation is a heuristic, not proof of a successful compromise.

## Example Alert

```json
{
  "rule_id": "SSH-PASSWORD-SPRAY-001",
  "title": "Possible SSH password spraying activity",
  "severity": "HIGH",
  "source_ip": "203.0.113.10",
  "failed_attempts": 5,
  "successful_login_after_failures": true,
  "recommendation": "Investigate the successful login immediately."
}
```

The IP address above is reserved for documentation and examples.

## Running Tests

Run the complete test suite:

```bash
python -m unittest discover -s tests -v
```

The tests cover:

- Log parsing.
- Invalid IP addresses.
- Timestamp formats.
- Duplicate event handling.
- Brute-force detection.
- Password-spraying detection.
- Alert severity.
- Successful-login evidence.
- Alert identifiers and recommendations.
- Invalid detection configurations.

## Security Limitations

This is an educational SOC monitoring project and is not a production SIEM.

Current limitations include:

- IPv4 validation only.
- Detection is focused on Linux SSH authentication logs.
- Successful-login correlation currently uses the source IP rather than matching the targeted account.
- Detection rules use configurable thresholds and may generate false positives.
- No live log ingestion or real-time monitoring yet.

## Future Improvements

- IPv6 support.
- More advanced event correlation.
- Real-time log monitoring.
- Additional detection rules.
- Alert filtering and prioritization.
- Dashboard for security monitoring.
- Improved investigation workflow.

## Author

Developed as a cybersecurity learning project focused on SOC operations, log analysis, threat detection, and Python automation.
