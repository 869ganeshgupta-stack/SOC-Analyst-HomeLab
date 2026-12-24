# Splunk SIEM Investigation

## Overview
Login monitoring practice using Splunk Cloud.

## Dataset
`soc_siem_practice_logs.csv`: 11 **synthetic** Windows login events. This is separate from `security_events.csv` in the main folder, which the Python script analyses.

## Completed
- Data audit (index, sourcetype, event count)
- Failed (4625) and successful (4624) login comparison by IP and account
- Investigation report with MITRE ATT&CK mapping

## Result
5 failed logins for `administrator` from 198.51.100.25 in about 4 minutes, with no success from that IP in this dataset.

## Files
- [SPL queries](SPL-Queries/login_analysis.spl)
- [Incident report 01](incident-reports/incident_report_01.md)

## Pending
- Time-window detection query
- Splunk alert
- Screenshots
