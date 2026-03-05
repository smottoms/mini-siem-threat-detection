# 🛡 Mini SIEM Threat Detection Engine

A lightweight **Security Information and Event Management (SIEM)** detection engine built with **Python, Docker, and Loki**.

This project demonstrates how **security monitoring systems detect suspicious activity** in Windows environments using **rule-based detection logic**.

The system queries logs from **Grafana Loki** and applies detection rules to identify potential threats.

---

# 🚀 Features

- Rule-based threat detection engine
- Dockerized deployment
- Loki log aggregation
- Windows security event detection
- JSON-based detection rules
- Alert logging system

---

# 🧠 Detection Rules

The system currently detects the following suspicious activities:

### Failed RDP Login
Detects Windows Event ID **4625** with logon type **10**, which indicates a failed Remote Desktop login attempt.

### Suspicious PowerShell Execution
Detects potentially malicious PowerShell commands containing indicators like:

```
encodedcommand
iex
invoke-expression
downloadstring
base64
```

### Possible Malware Execution
Detects execution of suspicious files from locations commonly used by malware such as:

```
AppData
Temp
```

Suspicious file types monitored:

```
.exe
.bat
.vbs
.tmp
```

### Registry Tampering
Detects potential persistence techniques involving registry modifications such as:

```
Run
RunOnce
Policies
PowerShell
```

---

# 🏗 Architecture

```
Windows Logs
      │
      ▼
   Winlogbeat
      │
      ▼
     Loki
      │
      ▼
 Detection Engine (Python)
      │
      ▼
   Alerts Log
```

The detection engine continuously queries Loki and evaluates incoming events against defined rules.

---

# 📂 Project Structure

```
mini_siem
│
├── detector.py
│
├── rules
│   ├── malware_execution.json
│   ├── powershell_suspicious.json
│   ├── rdp_fail.json
│   └── registry_tamper.json
│
├── alerts
│   └── alerts.log
│
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

# ⚙ Requirements

- Docker
- Docker Compose

---

# 🐳 Run with Docker

Build and start the system:

```
docker compose up --build
```

Check running containers:

```
docker ps
```

You should see:

```
mini_siem-detector
mini_siem-loki
```

---

# 🔎 Check Loki Status

Open in browser:

```
http://localhost:3100/ready
```

Expected response:

```
ready
```

---

# 📊 Detection Output

When suspicious activity is detected, the engine prints alerts such as:

```
[ALERT] Failed RDP login detected
[ALERT] Suspicious PowerShell Activity
[ALERT] Possible malware execution detected
```

Alerts are stored in:

```
alerts/alerts.log
```

---

# 📚 Learning Objectives

This project demonstrates:

- SIEM detection logic
- Log aggregation with Loki
- Rule-based security monitoring
- Blue team detection engineering
- Containerized security tools

---

# ⚠ Disclaimer

This project is created **for educational and cybersecurity research purposes only**.

Do not use this project to monitor systems without proper authorization.

---

# 👨‍💻 Author

**Toms Johnson**

Cybersecurity Enthusiast  
Future Penetration Tester