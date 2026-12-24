# SOC Analyst Home Lab

## Project Overview
A hands-on cybersecurity project focused on Windows login monitoring, security event analysis, and brute-force detection using Python and Splunk Cloud.

## Problem Statement
Repeated failed login attempts may indicate brute-force attacks. Manually monitoring Windows Security Event Logs makes suspicious activities difficult to identify.

This project aims to analyze Windows Security Logs, identify suspicious login patterns, and support security investigations.

## Tools & Technologies
- Python
- Splunk Cloud
- Windows Event Viewer
- SPL (Search Processing Language)
- Windows Security Event Logs

## Project Components

### 1. Python Log Analyzer
- Analyze Windows Security Event Logs.
- Identify successful logins (Event ID 4624).
- Identify failed logins (Event ID 4625).
- Detect repeated failed login attempts.

### 2. Splunk SIEM
- Import Windows Security Event Logs.
- Monitor successful and failed login activities.
- Investigate suspicious login patterns.
- Correlate login events to investigate possible unauthorized access.

## Project Status
In Progress – Improving detections, investigation documentation, and SIEM practical experience.

## Disclaimer
This project is developed for educational and cybersecurity lab purposes.
