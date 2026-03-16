#!/usr/bin/env python3
"""
onboard_aws_account.py
======================
Automates full Splunk onboarding for a new AWS account.
Creates indexes, configures S3/SQS inputs for CloudTrail and VPC Flow Logs,
updates lookup tables, and deploys forwarder configs via deployment server.

Usage:
    python3 onboard_aws_account.py \
        --account-id 123456789012 \
        --account-name "my-new-account" \
        --environment prod \
        --enable-cloudtrail \
        --enable-guardduty \
        --enable-vpc-flow-logs

Prerequisites:
    pip3 install splunk-sdk boto3 requests
"""

import argparse
import csv
import json
import logging
import os
import sys
from pathlib import Path

import boto3
import splunklib.client as splunk_client
import splunklib.results as splunk_results

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("splunk-onboarding")


# ─── Splunk connection ────────────────────────────────────────────────────────
def get_splunk_service(host: str, port: int, token: str) -> splunk_client.Service:
    service = splunk_client.connect(
        host=host,
        port=port,
        splunkToken=token,
        scheme="https",
    )
    logger.info(f"Connected to Splunk: {host}:{port}")
    return service


# ─── Index management ─────────────────────────────────────────────────────────
def create_index(service: splunk_client.Service, index_name: str, retention_days: int = 90):
    """Create a Splunk index if it doesn't already exist."""
    try:
        existing = service.indexes[index_name]
        logger.info(f"Index '{index_name}' already exists — skipping creation")
        return existing
    except KeyError:
        pass

    index = service.indexes.create(
        index_name,
        **{
            "frozenTimePeriodInSecs": retention_days * 86400,
            "maxDataSize": "auto_high_volume",
            "homePath": f"$SPLUNK_DB/{index_name}/db",
            "coldPath": f"$SPLUNK_DB/{index_name}/colddb",
            "thawedPath": f"$SPLUNK_DB/{index_name}/thaweddb",
        }
    )
    logger.info(f"Created index '{index_name}' (retention: {retention_days} days)")
    return index


def create_account_indexes(service: splunk_client.Service, account_id: str, account_name: str):
    """Create all standard indexes for a new AWS account."""
    indexes = [
        (f"aws_cloudtrail_{account_name}", 365),
        (f"aws_vpc_flow_{account_name}", 90),
        (f"aws_guardduty_{account_name}", 365),
        (f"aws_cloudwatch_{account_name}", 60),
        (f"aws_config_{account_name}", 180),
    ]

    created = []
    for index_name, retention in indexes:
        idx = create_index(service, index_name, retention)
        created.append(index_name)

    logger.info(f"Created {len(created)} indexes for account {account_name} ({account_id})")
    return created


# ─── Data inputs ──────────────────────────────────────────────────────────────
def configure_cloudtrail_input(
    service: splunk_client.Service,
    account_id: str,
    account_name: str,
    s3_bucket: str,
    sqs_queue_url: str,
    aws_region: str = "us-east-1",
):
    """Configure S3+SQS input for CloudTrail logs."""
    input_name = f"aws_cloudtrail_{account_name}"

    input_config = {
        "name": input_name,
        "aws_account": f"aws_{account_name}",
        "aws_region": aws_region,
        "bucket_name": s3_bucket,
        "bucket_prefix": f"AWSLogs/{account_id}/CloudTrail/",
        "sqs_queue": sqs_queue_url,
        "index": f"aws_cloudtrail_{account_name}",
        "sourcetype": "aws:cloudtrail",
        "interval": "30",
    }

    try:
        # Uses the Splunk Add-on for AWS input endpoint
        service.inputs.create(kind="aws_cloudtrail", **input_config)
        logger.info(f"CloudTrail input configured for {account_name}: s3://{s3_bucket}")
    except Exception as e:
        logger.warning(f"CloudTrail input may already exist or failed: {e}")


def configure_vpc_flow_input(
    service: splunk_client.Service,
    account_id: str,
    account_name: str,
    s3_bucket: str,
    aws_region: str = "us-east-1",
):
    """Configure S3 input for VPC Flow Logs."""
    input_config = {
        "name": f"aws_vpc_flow_{account_name}",
        "aws_account": f"aws_{account_name}",
        "aws_region": aws_region,
        "bucket_name": s3_bucket,
        "bucket_prefix": f"AWSLogs/{account_id}/vpcflowlogs/",
        "index": f"aws_vpc_flow_{account_name}",
        "sourcetype": "aws:cloudwatchlogs:vpcflow",
        "interval": "60",
    }

    try:
        service.inputs.create(kind="aws_s3", **input_config)
        logger.info(f"VPC Flow Log input configured for {account_name}")
    except Exception as e:
        logger.warning(f"VPC Flow input may already exist or failed: {e}")


def configure_guardduty_input(
    service: splunk_client.Service,
    account_id: str,
    account_name: str,
    aws_region: str = "us-east-1",
):
    """Configure CloudWatch Events input for GuardDuty findings."""
    input_config = {
        "name": f"aws_guardduty_{account_name}",
        "aws_account": f"aws_{account_name}",
        "aws_region": aws_region,
        "index": f"aws_guardduty_{account_name}",
        "sourcetype": "aws:guardduty",
        "interval": "30",
    }

    try:
        service.inputs.create(kind="aws_guardduty", **input_config)
        logger.info(f"GuardDuty input configured for {account_name}")
    except Exception as e:
        logger.warning(f"GuardDuty input may already exist or failed: {e}")


# ─── Lookup table update ──────────────────────────────────────────────────────
def update_accounts_lookup(
    account_id: str,
    account_name: str,
    environment: str,
    owner_team: str = "platform-team",
    lookup_path: str = "lookups/aws_accounts.csv",
):
    """Append the new account to the aws_accounts.csv lookup file."""
    path = Path(lookup_path)
    rows = []
    fieldnames = ["account_id", "account_name", "environment", "owner_team"]

    if path.exists():
        with open(path, newline="") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

    # Check for duplicates
    if any(r["account_id"] == account_id for r in rows):
        logger.info(f"Account {account_id} already in lookup table")
        return

    rows.append({
        "account_id": account_id,
        "account_name": account_name,
        "environment": environment,
        "owner_team": owner_team,
    })

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    logger.info(f"Updated aws_accounts.csv: added {account_name} ({account_id})")


# ─── Saved search clone per account ──────────────────────────────────────────
def create_account_searches(
    service: splunk_client.Service,
    account_name: str,
    index_prefix: str,
):
    """Clone key saved searches scoped to the new account's indexes."""
    searches = [
        {
            "name": f"[{account_name}] Failed Console Logins",
            "search": (
                f"index=aws_cloudtrail_{account_name} eventName=ConsoleLogin "
                f"errorMessage=\"Failed authentication\" "
                f"| stats count by sourceIPAddress, userIdentity.arn "
                f"| where count > 5"
            ),
            "description": f"Failed login monitoring for account: {account_name}",
            "cron_schedule": "*/10 * * * *",
            "dispatch.earliest_time": "-15m",
            "dispatch.latest_time": "now",
        },
        {
            "name": f"[{account_name}] Root Account Usage",
            "search": (
                f"index=aws_cloudtrail_{account_name} userIdentity.type=Root "
                f"| table _time, eventName, sourceIPAddress, awsRegion"
            ),
            "description": f"Root account usage monitoring for account: {account_name}",
            "cron_schedule": "*/5 * * * *",
            "dispatch.earliest_time": "-10m",
            "dispatch.latest_time": "now",
            "alert.severity": "5",
            "alert.condition": "search count > 0",
        },
    ]

    for search_config in searches:
        try:
            service.saved_searches.create(**search_config)
            logger.info(f"Created saved search: {search_config['name']}")
        except Exception as e:
            logger.warning(f"Saved search creation failed or already exists: {e}")


# ─── Deployment server push ───────────────────────────────────────────────────
def trigger_deployment_server_reload(service: splunk_client.Service):
    """Trigger deployment server to push updated configs to forwarders."""
    try:
        endpoint = service.request(
            "/services/deployment/server/config/_reload",
            method="POST",
        )
        logger.info("Deployment server reload triggered")
    except Exception as e:
        logger.warning(f"Deployment server reload: {e}")


# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Onboard a new AWS account into Splunk")
    parser.add_argument("--account-id",    required=True, help="12-digit AWS account ID")
    parser.add_argument("--account-name",  required=True, help="Friendly name (e.g. cms-prod)")
    parser.add_argument("--environment",   required=True, choices=["dev", "staging", "prod"])
    parser.add_argument("--owner-team",    default="platform-team")
    parser.add_argument("--aws-region",    default="us-east-1")
    parser.add_argument("--cloudtrail-bucket", help="S3 bucket for CloudTrail logs")
    parser.add_argument("--vpc-flow-bucket",   help="S3 bucket for VPC Flow Logs")
    parser.add_argument("--cloudtrail-sqs",    help="SQS queue URL for CloudTrail notifications")
    parser.add_argument("--enable-cloudtrail", action="store_true")
    parser.add_argument("--enable-guardduty",  action="store_true")
    parser.add_argument("--enable-vpc-flow-logs", action="store_true")
    args = parser.parse_args()

    # ─── Connect to Splunk ────────────────────────────────────────────────────
    splunk_host  = os.environ.get("SPLUNK_HOST", "localhost")
    splunk_port  = int(os.environ.get("SPLUNK_PORT", "8089"))
    splunk_token = os.environ.get("SPLUNK_TOKEN") or _get_ssm_param("/splunk/api-token")

    service = get_splunk_service(splunk_host, splunk_port, splunk_token)

    logger.info(f"Starting onboarding for: {args.account_name} ({args.account_id})")

    # ─── Step 1: Create indexes ───────────────────────────────────────────────
    logger.info("Step 1/5 — Creating indexes...")
    create_account_indexes(service, args.account_id, args.account_name)

    # ─── Step 2: Configure data inputs ───────────────────────────────────────
    logger.info("Step 2/5 — Configuring data inputs...")
    if args.enable_cloudtrail and args.cloudtrail_bucket:
        configure_cloudtrail_input(
            service, args.account_id, args.account_name,
            args.cloudtrail_bucket, args.cloudtrail_sqs or "",
            args.aws_region,
        )

    if args.enable_vpc_flow_logs and args.vpc_flow_bucket:
        configure_vpc_flow_input(
            service, args.account_id, args.account_name,
            args.vpc_flow_bucket, args.aws_region,
        )

    if args.enable_guardduty:
        configure_guardduty_input(
            service, args.account_id, args.account_name, args.aws_region,
        )

    # ─── Step 3: Update lookup table ─────────────────────────────────────────
    logger.info("Step 3/5 — Updating account lookup table...")
    update_accounts_lookup(
        args.account_id, args.account_name,
        args.environment, args.owner_team,
    )

    # ─── Step 4: Create scoped saved searches ────────────────────────────────
    logger.info("Step 4/5 — Creating account-scoped saved searches...")
    create_account_searches(service, args.account_name, f"aws_cloudtrail_{args.account_name}")

    # ─── Step 5: Reload deployment server ────────────────────────────────────
    logger.info("Step 5/5 — Triggering deployment server reload...")
    trigger_deployment_server_reload(service)

    logger.info(f"Onboarding complete for {args.account_name} ({args.account_id})")
    logger.info("Next steps:")
    logger.info("  1. Verify data is flowing: Search 'index=aws_cloudtrail_{}'".format(args.account_name))
    logger.info("  2. Add account to dashboard filters")
    logger.info("  3. Confirm alert actions are firing correctly")

    return 0


def _get_ssm_param(name: str) -> str:
    ssm = boto3.client("ssm")
    return ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"]


if __name__ == "__main__":
    sys.exit(main())
