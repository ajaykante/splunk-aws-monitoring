# splunk-aws-monitoring

![Splunk](https://img.shields.io/badge/Splunk-Enterprise%208.x%2F9.x-00B4E0?logo=splunk)
![AWS](https://img.shields.io/badge/AWS-Multi--Account-FF9900?logo=amazon-aws)
![Terraform](https://img.shields.io/badge/Terraform-1.6%2B-7B42BC?logo=terraform)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python)
![License](https://img.shields.io/badge/license-MIT-blue)
![Maintained](https://img.shields.io/badge/Maintained-yes-green)

> **Enterprise Splunk environment built from scratch for AWS cloud monitoring, security operations, and federal compliance.**  
> Includes SPL saved searches, custom dashboards (including geolocation threat tracking), alert definitions, data inputs, Terraform IaC for the Splunk cluster itself, and Python automation for cloud account onboarding.  
> Designed for **multi-account AWS environments** aligned with **NIST 800-53 AU (Audit)**, **SI-4 (System Monitoring)**, and **CMS ARS** controls.

---

## 🔍 What This Covers

This repo documents the full Splunk architecture built and operated for a federal AWS environment:

| Area | What's Included |
|---|---|
| **Infrastructure** | Terraform modules for indexers, search heads, deployment server |
| **Data Onboarding** | Inputs for CloudTrail, VPC Flow Logs, GuardDuty, ClamAV, New Relic, custom apps |
| **Dashboards** | Security overview, geolocation threat map, infrastructure health, cost anomaly |
| **Saved Searches** | Failed logins, root account usage, S3 public exposure, GuardDuty findings |
| **Alerts** | Critical security events with SNS + PagerDuty escalation |
| **Lookups** | AWS account names, region codes, CIDR → owner mapping |
| **Automation** | Python scripts for new AWS account onboarding, index creation, app deployment |

---

## 📁 Repository Structure

```
splunk-aws-monitoring/
├── dashboards/
│   ├── security_overview.xml          # Main security posture dashboard
│   ├── geolocation_threat_map.xml     # Geo-IP request tracking (key differentiator)
│   ├── infrastructure_health.xml      # EC2, ECS, Lambda health overview
│   ├── cicd_pipeline_monitor.xml      # Jenkins + GitHub Actions monitoring
│   └── cost_anomaly_detection.xml     # AWS spend tracking via CloudWatch
├── searches/
│   └── saved/
│       ├── security_searches.conf     # Failed logins, root usage, IAM changes
│       ├── aws_cloudtrail.conf        # CloudTrail event queries
│       ├── vpc_flow_logs.conf         # Network anomaly detection
│       ├── guardduty_findings.conf    # GuardDuty threat intelligence
│       └── clamav_detections.conf     # Antivirus detection tracking
├── alerts/
│   ├── critical_security_alerts.conf  # P1 alerts → SNS + PagerDuty
│   └── compliance_alerts.conf         # NIST 800-53 compliance deviations
├── inputs/
│   ├── aws_cloudtrail_inputs.conf     # CloudTrail S3 + SQS inputs
│   ├── vpc_flow_inputs.conf           # VPC Flow Logs ingestion
│   ├── cloudwatch_inputs.conf         # CloudWatch metrics via AWS Add-on
│   └── custom_app_inputs.conf         # ClamAV, Jenkins, New Relic
├── transforms/
│   └── transforms.conf                # Field extractions and lookup definitions
├── lookups/
│   ├── aws_accounts.csv               # Account ID → name mapping
│   ├── aws_regions.csv                # Region code → friendly name
│   └── cidr_ownership.csv             # Internal CIDR → team/owner
├── scripts/
│   ├── python/
│   │   ├── onboard_aws_account.py     # Full account onboarding automation
│   │   ├── create_indexes.py          # Programmatic index creation via REST
│   │   ├── deploy_app.py              # Deploy Splunk apps via deployment server
│   │   └── splunk_health_check.py     # Cluster health + license usage checker
│   └── bash/
│       ├── install_uf.sh              # Universal Forwarder install script
│       └── configure_outputs.sh       # Configure UF → indexer cluster
├── terraform/
│   ├── modules/
│   │   ├── splunk-indexer/            # Indexer cluster on EC2
│   │   ├── splunk-search-head/        # Search head cluster + SHC
│   │   └── splunk-forwarder/          # Universal Forwarder via SSM
│   └── environments/
│       ├── dev/                       # Dev Splunk cluster
│       └── prod/                      # Production cluster (HA, multi-AZ)
└── docs/
    ├── ARCHITECTURE.md                # Full cluster architecture
    ├── ONBOARDING_RUNBOOK.md          # How to onboard a new AWS account
    └── SPL_REFERENCE.md               # Quick reference for common SPL patterns
```

---

## 🚀 Getting Started

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Splunk Enterprise | 8.2+ / 9.x | Core platform |
| Splunk AWS Add-on | 7.x+ | AWS data ingestion |
| Terraform | >= 1.6.0 | Infrastructure deployment |
| Python | >= 3.9 | Automation scripts |
| AWS CLI | >= 2.x | Account access |

### Install Python dependencies

```bash
pip3 install splunk-sdk boto3 requests
```

### Configure Splunk credentials

```bash
# Store in environment (never hardcode)
export SPLUNK_HOST="https://your-splunk-host:8089"
export SPLUNK_USERNAME="admin"
export SPLUNK_PASSWORD="$(aws ssm get-parameter --name /splunk/admin-password --with-decryption --query Parameter.Value --output text)"

# Or use a Splunk token
export SPLUNK_TOKEN="$(aws ssm get-parameter --name /splunk/api-token --with-decryption --query Parameter.Value --output text)"
```

---

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        SPLUNK ENTERPRISE CLUSTER                            │
│                                                                             │
│   Universal Forwarders          Indexer Cluster        Search Head Cluster  │
│   ┌─────────────────┐          ┌─────────────┐        ┌──────────────────┐ │
│   │ EC2 instances   │──────►  │  Indexer 1  │        │  Search Head 1   │ │
│   │ ECS containers  │          │  Indexer 2  │◄──────►│  Search Head 2   │ │
│   │ Lambda logs     │          │  Indexer 3  │        │  Search Head 3   │ │
│   └─────────────────┘          └─────────────┘        └──────────────────┘ │
│                                       ▲                         ▲           │
│   S3 / SQS Inputs                     │                         │           │
│   ┌─────────────────┐                 │                         │           │
│   │ CloudTrail      │─────────────────┘                         │           │
│   │ VPC Flow Logs   │                                   ┌───────────────┐   │
│   │ GuardDuty       │                                   │  Deployment   │   │
│   │ Config          │                                   │  Server       │   │
│   └─────────────────┘                                   └───────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Index Strategy

| Index | Data Source | Retention |
|-------|-------------|-----------|
| `aws_cloudtrail` | AWS CloudTrail events | 365 days |
| `aws_vpc_flow` | VPC Flow Logs | 90 days |
| `aws_guardduty` | GuardDuty findings | 365 days |
| `aws_cloudwatch` | CloudWatch metrics/logs | 60 days |
| `clamav` | Antivirus scan results | 180 days |
| `jenkins` | CI/CD build/deploy logs | 90 days |
| `newrelic` | APM + synthetic results | 30 days |
| `os_logs` | System logs (syslog, auth) | 90 days |

---

## 📊 Dashboards

### Geolocation Threat Map
The flagship dashboard — visualizes all inbound requests by source country, highlights known malicious IPs, and allows the security team to drill down by country, IP range, or time window.

**Key features:**
- Real-time geo-IP resolution of source IPs from CloudTrail and VPC Flow Logs
- Color-coded threat levels by country (green = normal, amber = elevated, red = blocked/suspicious)
- Drill-down to specific IPs, user agents, and API calls per country
- Side panel showing top offending IPs with full request history

### Security Overview Dashboard
Central pane of glass for the security team:
- Failed authentication attempts (last 24h trend)
- Root account usage events
- IAM policy changes
- S3 bucket exposure events
- GuardDuty high/critical findings
- ClamAV detections

### Infrastructure Health Dashboard
- EC2 instance health by environment (dev/staging/prod)
- ECS service status and task counts
- Lambda error rate and duration trends
- Application endpoint health (from New Relic synthetics)

---

## 🔍 Key SPL Searches

See `searches/saved/` for full configs. Highlights:

### Failed login attempts with geo-enrichment
```spl
index=aws_cloudtrail eventName=ConsoleLogin errorMessage="Failed authentication"
| iplocation sourceIPAddress
| stats count by sourceIPAddress, Country, Region, user
| where count > 5
| sort -count
| table sourceIPAddress, Country, Region, user, count
```

### Root account usage (immediate alert)
```spl
index=aws_cloudtrail userIdentity.type=Root
| stats count by eventName, sourceIPAddress, awsRegion, _time
| table _time, eventName, sourceIPAddress, awsRegion
```

### GuardDuty high/critical findings
```spl
index=aws_guardduty severity>=7
| eval threat_level=case(severity>=9,"CRITICAL", severity>=7,"HIGH", 1=1,"MEDIUM")
| stats count by type, threat_level, region, accountId
| sort -severity
```

### S3 public exposure detection
```spl
index=aws_cloudtrail eventSource=s3.amazonaws.com
  (eventName=PutBucketAcl OR eventName=PutBucketPolicy)
| where like(requestParameters, "%public%") OR like(requestParameters, "%AllUsers%")
| table _time, userIdentity.arn, bucketName, eventName, sourceIPAddress
```

### ClamAV detection alert
```spl
index=clamav status=FOUND
| rex field=_raw "FOUND: (?<malware_name>[^\s]+)"
| stats count by host, malware_name, file_path, _time
| sort -_time
```

### Unusual IAM activity
```spl
index=aws_cloudtrail eventSource=iam.amazonaws.com
  (eventName=CreateUser OR eventName=AttachUserPolicy OR
   eventName=CreateAccessKey OR eventName=UpdateAssumeRolePolicy)
| stats count by userIdentity.arn, eventName, awsRegion, _time
| where _time > relative_time(now(), "-1h@h")
```

---

## 🔔 Alerts

### Critical alerts (P1 → immediate SNS + PagerDuty)
- Root account login
- Console login from new country
- GuardDuty severity >= 9
- ClamAV malware detection
- S3 bucket made public
- CloudTrail logging disabled

### High alerts (P2 → Slack + SNS, 15-min response)
- >10 failed logins in 5 minutes from same IP
- IAM user created outside approved automation
- New access key created for root
- Security group opened to 0.0.0.0/0

See `alerts/` directory for full Splunk alert configurations.

---

## 🌐 AWS Account Onboarding

When a new AWS account joins the environment, run the onboarding script:

```bash
python3 scripts/python/onboard_aws_account.py \
  --account-id 123456789012 \
  --account-name "my-new-account" \
  --environment prod \
  --enable-cloudtrail \
  --enable-guardduty \
  --enable-vpc-flow-logs
```

This automatically:
1. Creates dedicated Splunk indexes for the new account
2. Configures S3 + SQS inputs for CloudTrail and VPC Flow Logs
3. Sets up account-specific saved searches and alerts
4. Adds the account to the `aws_accounts.csv` lookup table
5. Deploys the Splunk Universal Forwarder config via the deployment server

See [docs/ONBOARDING_RUNBOOK.md](docs/ONBOARDING_RUNBOOK.md) for the full runbook.

---

## 🏗️ Splunk Infrastructure (Terraform)

Deploy the full Splunk cluster on AWS:

```bash
cd terraform/environments/prod

# Initialize
terraform init

# Preview
terraform plan -var-file="prod.tfvars"

# Deploy
terraform apply -var-file="prod.tfvars"
```

### Cluster sizing (production)

| Component | Instance Type | Count | Storage |
|-----------|--------------|-------|---------|
| Indexers | r6i.2xlarge | 3 | 2TB gp3 EBS |
| Search Heads | c6i.xlarge | 3 | 200GB gp3 EBS |
| Deployment Server | t3.large | 1 | 100GB gp3 EBS |
| Heavy Forwarder | t3.xlarge | 2 | 500GB gp3 EBS |

---

## 🔐 Security & Compliance

| Control | Standard | Implementation |
|---------|----------|----------------|
| AU-2 | NIST 800-53 | CloudTrail + VPC Flow Log ingestion |
| AU-9 | NIST 800-53 | Splunk index protection, encrypted EBS |
| AU-12 | NIST 800-53 | All AWS API calls captured and indexed |
| SI-4 | NIST 800-53 | Real-time alerting on anomalous activity |
| IR-4 | NIST 800-53 | Automated alert → PagerDuty escalation |
| CMS ARS | CMS | Multi-account visibility and reporting |

---

## 📋 Lookup Tables

### `aws_accounts.csv`
Maps AWS account IDs to friendly names for dashboard display:
```csv
account_id,account_name,environment,owner_team
123456789012,cms-prod-account,prod,platform-team
234567890123,cms-staging-account,staging,platform-team
345678901234,cms-dev-account,dev,devops-team
```

### `cidr_ownership.csv`
Maps internal CIDR ranges to owning teams (used in VPC Flow Log dashboards):
```csv
cidr,team,environment,description
10.0.0.0/16,platform-team,prod,Production VPC
10.10.0.0/16,devops-team,dev,Development VPC
10.20.0.0/16,platform-team,staging,Staging VPC
```

---

> **Note:** All account IDs, IP addresses, hostnames, and internal CIDR ranges are replaced with placeholders. This repository documents Splunk patterns built for a production federal AWS environment supporting the Centers for Medicare & Medicaid Services (CMS). Sensitive configurations are stored in AWS SSM Parameter Store, not in this repo.
