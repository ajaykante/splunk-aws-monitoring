# SPL Quick Reference — AWS Security Monitoring

Commonly used SPL patterns for this environment. Copy and adapt as needed.

---

## CloudTrail

### All events from a specific user
```spl
index=aws_cloudtrail userIdentity.arn="arn:aws:iam::ACCOUNT:user/USERNAME"
| table _time, eventName, sourceIPAddress, awsRegion, errorCode
| sort -_time
```

### Events from a specific IP
```spl
index=aws_cloudtrail sourceIPAddress="1.2.3.4"
| stats count by eventName, userIdentity.arn, awsRegion
| sort -count
```

### Errors and access denied
```spl
index=aws_cloudtrail errorCode IN ("AccessDenied","UnauthorizedOperation","AuthFailure")
| stats count by userIdentity.arn, eventName, errorCode, awsRegion
| sort -count
```

### Changes to a specific resource
```spl
index=aws_cloudtrail requestParameters.bucketName="my-bucket-name"
| table _time, eventName, userIdentity.arn, sourceIPAddress
| sort -_time
```

### Baseline — top API callers
```spl
index=aws_cloudtrail
| stats count by userIdentity.arn
| sort -count
| head 20
```

---

## VPC Flow Logs

### All connections to a specific host
```spl
index=aws_vpc_flow (srcaddr="10.0.1.5" OR dstaddr="10.0.1.5")
| table _time, srcaddr, srcport, dstaddr, dstport, protocol, action, bytes
| sort -_time
```

### Bandwidth by destination — detect exfiltration
```spl
index=aws_vpc_flow action=ACCEPT direction=egress
| stats sum(bytes) as total_bytes by dstaddr
| eval mb = round(total_bytes/1024/1024, 2)
| sort -total_bytes
| head 20
| table dstaddr, mb
```

### Port scan detection — many ports from one source
```spl
index=aws_vpc_flow action=REJECT
| stats dc(dstport) as ports_tried, count as rejected by srcaddr
| where ports_tried > 20
| sort -ports_tried
```

---

## GuardDuty

### All active findings
```spl
index=aws_guardduty
| eval severity_label=case(severity>=9,"CRITICAL",severity>=7,"HIGH",severity>=4,"MEDIUM",1=1,"LOW")
| table _time, type, severity_label, region, accountId, description
| sort -severity
```

### Findings for a specific account
```spl
index=aws_guardduty accountId="123456789012"
| stats count by type, severity
| sort -severity
```

### Findings trend — last 30 days
```spl
index=aws_guardduty
| timechart span=1d count by type limit=5
```

---

## Splunk Health

### Index volume by day
```spl
| dbinspect index=aws_cloudtrail
| eval gb = round(rawSize/1024/1024/1024, 3)
| stats sum(gb) as total_gb by index
| sort -total_gb
```

### Search head job history
```spl
index=_audit action=search
| stats count, avg(exec_time) as avg_ms by user
| sort -count
```

### License usage
```spl
index=_internal source=*license_usage.log type=Usage
| timechart span=1d sum(b) as bytes
| eval gb = round(bytes/1024/1024/1024, 3)
```

---

## Useful SPL Functions

```spl
| iplocation sourceIPAddress          -- Geo-enrich an IP
| lookup aws_accounts.csv account_id  -- Resolve account ID to name
| eval mb = round(bytes/1024/1024, 2) -- Convert bytes to MB
| rex field=_raw "key=(?P<var>[^ ]+)" -- Extract a field with regex
| bucket _time span=1h                -- Group events into time buckets
| dedup sourceIPAddress               -- Remove duplicates
| transaction host maxspan=1h         -- Group related events
| predict count                       -- Forecast future values
```
