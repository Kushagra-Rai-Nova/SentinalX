# 🛡️ SentinelX

### AI-Assisted SOC Investigation, Threat Hunting & Automated Response Platform

> **SentinelX** is an advanced Security Operations Center (SOC) platform designed to simulate an enterprise-grade security monitoring and incident-response environment. It combines SIEM capabilities, detection engineering, threat intelligence, MITRE ATT&CK mapping, threat hunting, AI-assisted investigation, risk scoring, and controlled SOAR automation into a single platform.

---

## 📌 Overview

Modern SOC analysts don't simply look at alerts.

They need to answer:

* What happened?
* Is this actually malicious?
* Which user and endpoint are affected?
* What other events are related?
* What MITRE ATT&CK techniques are involved?
* How severe is the incident?
* Which indicators are malicious?
* What should happen next?
* Can the response be safely automated?

**SentinelX** is designed around this complete investigation lifecycle:

```text
Security Events
      │
      ▼
Event Normalization
      │
      ▼
Detection Engine
      │
      ▼
Security Alerts
      │
      ▼
Alert Correlation
      │
      ▼
Risk Scoring
      │
      ▼
Incident Creation
      │
      ├───────────────┐
      ▼               ▼
Threat Intel      MITRE ATT&CK
      │               │
      └───────┬───────┘
              ▼
       Threat Hunting
              │
              ▼
      AI Investigation
              │
              ▼
     Response Recommendation
              │
              ▼
       Human Approval
              │
              ▼
      Controlled Response
              │
              ▼
          Audit Trail
```

---

# ✨ Key Features

## 🔍 Security Event Monitoring

Collect and normalize security telemetry from multiple sources:

* Windows events
* Linux authentication events
* Process creation
* Network connections
* DNS queries
* Firewall events
* Web requests
* Authentication events
* File activity
* Privilege changes
* Service changes
* Scheduled tasks

---

## 🚨 Detection Engineering

SentinelX uses YAML-based detection rules inspired by modern detection-as-code practices.

Example detection categories:

* Brute force
* Password spraying
* Suspicious PowerShell
* Encoded PowerShell
* Credential access
* Persistence
* Lateral movement
* Log clearing
* Security service modification
* Malicious network connections
* Suspicious DNS activity

The platform supports:

```text
Detection Rule
      ↓
Rule Parser
      ↓
Condition Evaluation
      ↓
Detection Match
      ↓
Alert Generation
```

---

# 🎯 MITRE ATT&CK Integration

Detections and incidents are mapped to MITRE ATT&CK techniques.

Example:

| Detection          | MITRE Technique | Tactic                        |
| ------------------ | --------------- | ----------------------------- |
| Brute Force        | T1110           | Credential Access             |
| PowerShell         | T1059.001       | Execution                     |
| Valid Accounts     | T1078           | Defense Evasion / Persistence |
| Scheduled Task     | T1053.005       | Persistence                   |
| Credential Dumping | T1003           | Credential Access             |

The platform provides MITRE coverage visualization to help identify detection gaps.

---

# 🧠 AI-Assisted SOC Investigation

SentinelX provides an AI investigation layer that analyzes structured incident evidence.

The AI receives:

```text
Incident
+
Alerts
+
Events
+
Timeline
+
IOCs
+
Threat Intelligence
+
MITRE Mapping
```

and generates:

* Investigation summary
* Evidence analysis
* Attack timeline
* Potential attack path
* MITRE analysis
* Risk assessment
* Recommended actions
* Confidence score

### AI Safety

The AI **cannot directly execute security actions**.

All response actions must pass through:

```text
AI Recommendation
        ↓
Analyst Review
        ↓
Permission Check
        ↓
Approval
        ↓
Response Engine
        ↓
Audit Log
```

---

# 🕵️ Threat Hunting

SentinelX provides an analyst-focused threat hunting interface.

Example query:

```text
process_name contains "powershell"
AND
command_line contains "EncodedCommand"
```

Analysts can:

* Search events
* Filter results
* Investigate events
* Save queries
* Export results
* Create detections from hunts

The platform uses a safe query parser rather than allowing raw database queries from users.

---

# 🧬 Alert Correlation

One of the core SentinelX capabilities is correlation.

Instead of treating every alert independently:

```text
Failed Login
Failed Login
Failed Login
Successful Login
PowerShell
Network Connection
```

SentinelX can correlate them into:

```text
INC-2026-0001

Possible Account Compromise
```

This allows analysts to investigate the **attack story**, rather than hundreds of individual alerts.

---

# 📊 Risk Scoring

Each alert and incident receives a risk score from **0–100**.

Example factors:

```text
Base Severity
      +
Asset Criticality
      +
User Privilege
      +
IOC Reputation
      +
Behavioral Anomaly
      +
Correlation Bonus
```

Severity classification:

|  Score | Severity    |
| -----: | ----------- |
|   0–29 | 🟢 Low      |
|  30–59 | 🟡 Medium   |
|  60–79 | 🟠 High     |
| 80–100 | 🔴 Critical |

The system also explains why a score was assigned.

Example:

```text
Risk Score: 92

Known malicious IP       +30
Privileged account       +20
PowerShell execution     +15
Credential access        +20
Multi-stage correlation  +7
────────────────────────────
Total                     92
```

---

# 🌐 Threat Intelligence

SentinelX extracts and enriches indicators such as:

* IP addresses
* Domains
* URLs
* SHA256 hashes
* SHA1 hashes
* MD5 hashes
* Email addresses

The architecture supports:

* Local IOC database
* MISP integration
* OpenCTI integration
* External reputation providers

External services are optional.

The platform remains functional using local threat intelligence data.

---

# ⚙️ SOAR / Automated Response

SentinelX includes controlled response automation.

Supported actions include:

```text
BLOCK_IP
DISABLE_USER
ISOLATE_HOST
RESET_PASSWORD
CREATE_TICKET
SEND_NOTIFICATION
ADD_IOC_BLOCKLIST
```

### Safety First

The default configuration uses:

```text
SIMULATION_MODE=true
```

Example:

```text
Action:
BLOCK_IP

Target:
10.10.10.20

Result:
SIMULATED_SUCCESS
```

This makes the project safe for demonstrations and development environments.

---

# 🖥️ SOC Dashboard

The dashboard provides an overview of the security environment.

### KPIs

* Total alerts
* Critical alerts
* Open incidents
* MTTA
* MTTR
* False positive rate
* Detection coverage
* Active IOCs

### Visualizations

* Alerts over time
* Severity distribution
* Incident trends
* MITRE ATT&CK coverage
* Top attack techniques
* Top attacking IPs
* Top targeted hosts
* Top targeted users
* Detection performance

---

# 🔬 Incident Investigation

Every incident provides a complete investigation workspace.

### Incident information

```text
Incident ID
Title
Severity
Risk Score
Status
Assigned Analyst
Created
Updated
```

### Investigation tabs

```text
Overview
Timeline
Alerts
Entities
MITRE ATT&CK
Threat Intelligence
AI Investigation
Attack Graph
Response
Notes
Audit
```

---

# 🕸️ Attack Graph

SentinelX visualizes relationships between entities involved in an incident.

Example:

```text
Attacker IP
    │
    ▼
Brute Force
    │
    ▼
Compromised Account
    │
    ▼
Windows Host
    │
    ▼
PowerShell
    │
    ▼
Credential Access
    │
    ▼
Lateral Movement
```

This allows analysts to understand the attack path quickly.

---

# 🧪 Security Event Simulator

SentinelX includes a safe synthetic attack simulator.

It generates telemetry instead of executing real malicious payloads.

Supported scenarios:

```text
brute-force
password-spray
powershell
persistence
credential-access
lateral-movement
ransomware
multi-stage
```

Example:

```bash
python simulator/generate_events.py --scenario multi-stage
```

---

# 🔥 Multi-Stage Attack Demonstration

The primary SentinelX demonstration simulates:

```text
1. Brute Force
        ↓
2. Successful Authentication
        ↓
3. PowerShell Execution
        ↓
4. Credential Access Indicator
        ↓
5. Lateral Movement
        ↓
6. Suspicious Network Connection
```

Expected platform behavior:

```text
Synthetic Events
      ↓
Detection
      ↓
Multiple Alerts
      ↓
Correlation
      ↓
Critical Incident
      ↓
Risk Score
      ↓
IOC Enrichment
      ↓
MITRE Mapping
      ↓
Threat Hunting
      ↓
AI Investigation
      ↓
Response Recommendation
      ↓
Human Approval
      ↓
Simulated Response
      ↓
Audit Log
```

---

# 🏗️ Architecture

```text
                    ┌─────────────────────┐
                    │      React UI       │
                    │     TypeScript      │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │      FastAPI        │
                    │       Backend       │
                    └──────────┬──────────┘
                               │
            ┌──────────────────┼──────────────────┐
            │                  │                  │
            ▼                  ▼                  ▼
     ┌─────────────┐    ┌─────────────┐    ┌──────────────┐
     │ PostgreSQL  │    │    Redis    │    │ Elasticsearch│
     │ Application │    │ Queue/Cache │    │ Security Logs│
     │ Data        │    │             │    │              │
     └─────────────┘    └──────┬──────┘    └──────────────┘
                               │
                               ▼
                      ┌─────────────────┐
                      │ Celery Workers  │
                      └────────┬────────┘
                               │
          ┌────────────────────┼────────────────────┐
          ▼                    ▼                    ▼
   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
   │  Detection   │    │ Correlation  │    │ Threat Intel │
   │    Engine    │    │    Engine    │    │    Engine    │
   └──────────────┘    └──────────────┘    └──────────────┘
          │                    │                    │
          └────────────────────┼────────────────────┘
                               ▼
                      ┌─────────────────┐
                      │ Incident Engine │
                      └────────┬────────┘
                               │
                 ┌─────────────┴─────────────┐
                 ▼                           ▼
          ┌──────────────┐           ┌──────────────┐
          │ AI Analyst   │           │ SOAR Engine  │
          │ Investigation│           │              │
          └──────────────┘           └──────────────┘
```

---

# 🛠️ Technology Stack

## Frontend

* React
* TypeScript
* Vite
* Tailwind CSS
* React Router
* TanStack Query
* Recharts
* Lucide Icons

## Backend

* Python
* FastAPI
* Pydantic
* SQLAlchemy
* Alembic

## Data

* PostgreSQL
* Elasticsearch
* Redis

## Background Processing

* Celery

## Detection

* YAML
* Sigma-style detection rules
* MITRE ATT&CK

## Threat Intelligence

* Local IOC database
* MISP
* OpenCTI
* STIX/TAXII concepts

## AI

* LLM provider abstraction
* OpenAI-compatible provider
* Ollama-compatible local provider
* Deterministic fallback

## DevOps

* Docker
* Docker Compose
* GitHub Actions

---

# 📁 Project Structure

```text
sentinelx/
│
├── README.md
├── docker-compose.yml
├── .env.example
├── Makefile
│
├── docs/
│   ├── architecture.md
│   ├── api.md
│   ├── detection-engine.md
│   ├── threat-hunting.md
│   ├── ai-investigation.md
│   ├── incident-response.md
│   ├── deployment.md
│   └── security.md
│
├── backend/
│   ├── alembic/
│   └── app/
│       ├── models/
│       ├── schemas/
│       ├── api/
│       ├── services/
│       ├── engines/
│       ├── workers/
│       ├── integrations/
│       ├── security/
│       └── tests/
│
├── frontend/
│   └── src/
│       ├── components/
│       ├── pages/
│       ├── layouts/
│       ├── hooks/
│       ├── services/
│       ├── types/
│       └── utils/
│
├── detections/
│   ├── authentication/
│   ├── execution/
│   ├── persistence/
│   ├── credential_access/
│   ├── lateral_movement/
│   ├── defense_evasion/
│   └── exfiltration/
│
├── mitre/
│
├── sample-data/
│
├── simulator/
│
└── scripts/
```

---

# Phase 1 — Foundation

The platform is deployed using Docker Compose with four services: backend (FastAPI), frontend (React), PostgreSQL, Redis, and Elasticsearch.

## Project Structure

```
sentinelx/
├── backend/           # FastAPI application
│   ├── app/
│   │   ├── api/v1/    # REST API routes
│   │   ├── models/    # SQLAlchemy models
│   │   ├── schemas/   # Pydantic schemas
│   │   ├── security/  # Auth, JWT, password hashing
│   │   └── middleware/ # Request ID, CORS
│   ├── alembic/       # Database migrations
│   └── tests/         # Backend test suite
├── frontend/          # React + TypeScript + Vite
│   └── src/
│       ├── api/       # API client
│       ├── components/ # Reusable components
│       ├── contexts/  # React contexts (auth)
│       ├── layouts/   # Page layouts
│       ├── pages/     # Route pages
│       └── types/     # TypeScript types
├── docs/              # Documentation
├── docker-compose.yml # Service orchestration
└── Makefile           # Development commands
```

## Prerequisites

Install:

* Git
* Docker & Docker Compose
* Python 3.12+ (for local development)
* Node.js 20+ (for local frontend development)

## Quick Start

```bash
# Clone and enter the repository
git clone <YOUR_REPOSITORY_URL>
cd sentinelx

# Copy environment file and edit as needed
cp .env.example .env

# Start all services
docker compose up --build
```

## Local Development (without Docker)

### Backend

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate    # Windows
source .venv/bin/activate # Linux/Mac
pip install -r requirements.txt
cp ../.env.example ../.env
uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

The frontend dev server proxies `/api/` and `/health` to `http://localhost:8000`.

## Health Checks

| Endpoint          | Description                          |
| ----------------- | ------------------------------------ |
| `GET /health`     | Application info and status          |
| `GET /health/live`| Liveness probe                       |
| `GET /health/ready`| Readiness probe (DB, Redis, ES)     |

Verify the platform is running:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/health/live
curl http://localhost:8000/health/ready
```

## Database

```bash
# Run migrations
make migrate

# Seed development data (Phase 2+)
make seed
```

## Testing

```bash
# All backend tests
make test-backend

# Or directly
cd backend && pytest -v
```

## Linting & Formatting

```bash
make lint      # Ruff + ESLint
make format    # Black + Prettier
```

---

# ⚙️ Environment Configuration

Example:

```env
DATABASE_URL=postgresql://user:password@postgres:5432/sentinelx

REDIS_URL=redis://redis:6379/0

ELASTICSEARCH_URL=http://elasticsearch:9200

JWT_SECRET=change-me
JWT_EXPIRE_MINUTES=60

AI_PROVIDER=deterministic
AI_API_KEY=
AI_MODEL=

SIMULATION_MODE=true
```

### AI Providers

Supported architecture:

```text
deterministic
openai
ollama
```

The deterministic provider allows SentinelX to operate without an external AI service.

---

# 🔐 Security

SentinelX implements:

* JWT authentication
* Role-based access control
* Password hashing
* Input validation
* Rate limiting
* Audit logging
* Secure API design
* Secret protection
* Request IDs
* Structured logging
* Dependency security checks
* Controlled response execution

### Important

This project is designed for **authorized lab and educational environments**.

The included attack simulator generates synthetic telemetry and does not require executing real malware.

---

# 🧪 Detection Testing

Every detection should have positive and negative test cases.

Example:

```text
SX-EXEC-001

Positive:
PowerShell -EncodedCommand ...

Expected:
MATCH
```

```text
Negative:
PowerShell Get-Process

Expected:
NO_MATCH
```

Run detection tests using the project's test runner.

---

# 📈 SOC Metrics

SentinelX calculates:

### MTTA

Mean Time to Acknowledge.

```text
Alert Creation → Analyst Acknowledgement
```

### MTTR

Mean Time to Resolve.

```text
Incident Creation → Incident Resolution
```

### False Positive Rate

```text
False Positives
──────────────── × 100
Total Alerts
```

### Detection Coverage

```text
Covered Techniques
──────────────────── × 100
Target Techniques
```

---

# 🔌 Integrations

SentinelX is designed with provider abstractions.

Supported/extendable integrations include:

```text
Threat Intelligence
├── Local IOC Database
├── MISP
└── OpenCTI

Ticketing
├── Mock ServiceNow
└── ServiceNow

Notifications
├── Webhook
├── Email
└── Microsoft Teams

AI
├── Deterministic
├── OpenAI-compatible
└── Ollama-compatible
```

External integrations are optional.

---

# 🧑‍💻 Development Commands

```bash
make up
```

Start services.

```bash
make down
```

Stop services.

```bash
make build
```

Build containers.

```bash
make logs
```

View logs.

```bash
make migrate
```

Run migrations.

```bash
make seed
```

Load demo data.

```bash
make test
```

Run tests.

```bash
make lint
```

Run linting.

```bash
make format
```

Format code.

```bash
make security-check
```

Run security checks.

---

# 🎬 Demo Scenario

After starting SentinelX, execute:

```bash
python simulator/generate_events.py --scenario multi-stage
```

The platform should detect a simulated attack chain.

Expected:

```text
Brute Force
     ↓
Successful Authentication
     ↓
PowerShell
     ↓
Credential Access
     ↓
Lateral Movement
     ↓
Suspicious Network Activity
```

SentinelX should then create a correlated incident.

Example:

```text
INC-2026-0001

Possible Account Compromise
and Lateral Movement

Severity: CRITICAL
Risk Score: 94
```

---

# 🏆 What This Project Demonstrates

This project demonstrates practical knowledge of:

### SOC Operations

* Alert monitoring
* Alert triage
* Incident investigation
* Incident lifecycle
* Escalation
* Evidence analysis

### Detection Engineering

* Detection-as-code
* Sigma-style rules
* Detection testing
* False-positive analysis
* MITRE ATT&CK mapping

### Threat Hunting

* Event investigation
* Query building
* IOC hunting
* Behavioral analysis
* Attack-chain investigation

### Threat Intelligence

* IOC extraction
* IOC enrichment
* Threat reputation
* STIX/TAXII concepts
* MISP/OpenCTI integration

### Incident Response

* Containment
* Eradication recommendations
* Recovery workflow
* Response approval
* Audit trail

### Security Engineering

* RBAC
* Authentication
* Secure APIs
* Logging
* Secrets management
* Security testing

### DevSecOps

* Docker
* CI/CD
* Automated testing
* Dependency scanning
* Infrastructure health monitoring

---

# 📊 Project Maturity

| Capability                  | Level                 |
| --------------------------- | --------------------- |
| SIEM-style Event Processing | Advanced              |
| Detection Engineering       | Advanced              |
| Alert Correlation           | Advanced              |
| Threat Hunting              | Advanced              |
| Threat Intelligence         | Advanced              |
| MITRE ATT&CK                | Advanced              |
| Incident Response           | Advanced              |
| SOAR                        | Advanced              |
| AI Investigation            | Advanced              |
| Security Automation         | Advanced              |
| Docker/DevOps               | Intermediate–Advanced |
| Full-stack Development      | Advanced              |

---

# 🔮 Future Enhancements

Potential future improvements:

* UEBA
* Graph-based attack-path analysis
* Cloud security monitoring
* AWS CloudTrail ingestion
* Azure Sentinel-compatible detections
* Kubernetes security monitoring
* EDR integration
* YARA scanning
* Malware sandbox integration
* Sigma rule conversion
* Detection quality scoring
* Automated purple-team testing
* Advanced anomaly detection
* OpenTelemetry integration
* Multi-tenant SOC architecture

---

# ⚠️ Disclaimer

SentinelX is intended for:

* Cybersecurity education
* SOC analyst training
* Detection engineering research
* Authorized security testing
* Portfolio demonstrations
* Isolated laboratory environments

Do not use the platform or its attack-simulation capabilities against systems you do not own or have explicit authorization to test.

Response automation is configured for simulation by default.

---

# 📜 License

This project is released under the license specified in the repository.

---

# 👨‍💻 Author

**Kushagra Rai**

Cybersecurity Analyst | SOC | Threat Detection | Security Automation

Areas of interest:

```text
SOC Operations
Threat Detection
Threat Hunting
SIEM
EDR
MITRE ATT&CK
Security Automation
Python
Cloud Security
Incident Response
```

---

# ⭐ If You Find This Project Useful

Give the repository a ⭐ and feel free to use SentinelX as a foundation for building your own SOC laboratory.

---

## SentinelX

> **Detect. Investigate. Hunt. Respond. Learn.**
