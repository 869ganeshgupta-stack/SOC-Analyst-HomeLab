
import csv
import re
from datetime import datetime, timedelta
from collections import defaultdict

file_path = "security_events.csv"

failed = 0
successful = 0
failed_attempts = defaultdict(list)

with open(file_path, "r", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    for row in reader:
        event_id = str(row["Id"])

        if event_id == "4624":
            successful += 1

        elif event_id == "4625":
            failed += 1

            message = row["Message"]

            account_match = re.search(
                r"Account For Which Logon Failed:\s*.*?Account Name:\s*(.+)",
                message,
                re.S
            )

            time_text = row["TimeCreated"]

            if account_match:
                account = account_match.group(1).strip()

                try:
                    event_time = datetime.strptime(
                        time_text, "%d-%m-%Y %H:%M:%S"
                    )

                    failed_attempts[account].append(event_time)

                except ValueError:
                    print("Could not read timestamp:", time_text)

total = failed + successful

print("===== SOC SECURITY LOG ANALYZER =====")
print("Total Events:", total)
print("Successful Logins:", successful)
print("Failed Login Attempts:", failed)

if total > 0:
    print("Success Rate:", round(successful / total * 100, 2), "%")
    print("Failure Rate:", round(failed / total * 100, 2), "%")

print("\n===== THREAT DETECTION =====")

alert_found = False

for account, times in failed_attempts.items():
    times.sort()

    for i in range(len(times)):
        window_end = times[i] + timedelta(minutes=5)

        attempts = [
            t for t in times
            if times[i] <= t <= window_end
        ]

        if len(attempts) >= 5:
            print("ALERT: Repeated failed logins detected!")
            print("Account:", account)
            print("Failed attempts within 5 minutes:", len(attempts))
            alert_found = True
            break

if not alert_found:
    print("No repeated failed login pattern detected.")
