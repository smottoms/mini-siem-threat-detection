import requests
import time
import json
import os
from dateutil import parser

# -------------------------------------------------------
# CONFIG
# -------------------------------------------------------

LOKI_URL = "http://localhost:3100/loki/api/v1/query"
RULES_DIR = "./rules"
ALERT_LOG = "./alerts/alerts.log"

# -------------------------------------------------------
# LOAD JSON RULE FILES
# -------------------------------------------------------

def load_json_rules():
    all_rules = {}
    for filename in os.listdir(RULES_DIR):
        if filename.endswith(".json"):
            path = os.path.join(RULES_DIR, filename)
            with open(path, "r") as f:
                data = json.load(f)
                all_rules[data["name"]] = data
    return all_rules


RULE_DATA = load_json_rules()
print("[INFO] Loaded rules:", list(RULE_DATA.keys()))


# -------------------------------------------------------
# DETECTION FUNCTIONS
# -------------------------------------------------------

def detect_failed_rdp(event):
    rule = RULE_DATA.get("Failed RDP Login")
    if not rule:
        return False, None

    if event.get("event_id") == rule["event_id"]:
        if event.get("logon_type") == rule["logon_type"]:
            return True, rule["message"]

    return False, None


def detect_suspicious_powershell(event):
    rule = RULE_DATA.get("Suspicious PowerShell")
    if not rule:
        return False, None

    msg = event.get("message", "").lower()
    for i in rule["indicators"]:
        if i in msg:
            return True, rule["message"]

    return False, None


def detect_malicious_execution(event):
    rule = RULE_DATA.get("Possible Malware Execution")
    if not rule:
        return False, None

    cmd = event.get("command_line", "").lower()

    # suspicious file extensions
    if any(ext in cmd for ext in rule["suspicious_extensions"]):
        # suspicious folder paths
        if any(path in cmd for path in rule["suspicious_paths"]):
            return True, rule["message"]

    return False, None


def detect_registry_tamper(event):
    rule = RULE_DATA.get("Registry Tampering Detected")
    if not rule:
        return False, None

    key = event.get("registry_key", "").lower()

    if any(w in key for w in rule["watch_keys"]):
        return True, rule["message"]

    return False, None


# -------------------------------------------------------
# RULE LIST
# -------------------------------------------------------

rules = [
    detect_failed_rdp,
    detect_suspicious_powershell,
    detect_malicious_execution,
    detect_registry_tamper
]


# -------------------------------------------------------
# PARSE LOKI ENTRY → PYTHON DICT
# -------------------------------------------------------

def parse_event(entry):
    timestamp, logline = entry
    try:
        event = json.loads(logline)
    except:
        event = {"raw": logline}

    event["timestamp"] = timestamp
    return event


# -------------------------------------------------------
# SAVE ALERTS
# -------------------------------------------------------

def save_alert(message, event):
    with open(ALERT_LOG, "a") as f:
        f.write(f"{time.ctime()} - {message} - {event}\n")


# -------------------------------------------------------
# FETCH LOGS FROM LOKI
# -------------------------------------------------------

def fetch_logs():
    query = '{job="winlogbeat"}'
    params = {"query": query}
    try:
        res = requests.get(LOKI_URL, params=params)
        return res.json()
    except:
        return {"data": {"result": []}}


# -------------------------------------------------------
# MAIN LOOP
# -------------------------------------------------------

print("[INFO] Mini-SIEM started. Watching logs...\n")

while True:
    logs = fetch_logs()

    for stream in logs.get("data", {}).get("result", []):
        for entry in stream.get("values", []):
            event = parse_event(entry)

            for rule in rules:
                detected, msg = rule(event)
                if detected:
                    print("[ALERT]", msg)
                    save_alert(msg, event)

    time.sleep(3)
