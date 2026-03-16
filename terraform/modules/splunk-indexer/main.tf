# -----------------------------------------------------------------------------
# Module: splunk-indexer
# Description: Splunk Indexer Cluster on EC2 — production-grade, multi-AZ
#              Configured for AWS add-on, S3 SmartStore, and KMS encryption
# -----------------------------------------------------------------------------

locals {
  indexer_name = "${var.environment}-splunk-indexer"
}

# ─── Security Group ───────────────────────────────────────────────────────────
resource "aws_security_group" "indexer" {
  name        = "${local.indexer_name}-sg"
  description = "Splunk Indexer — allow forwarders, search heads, and management"
  vpc_id      = var.vpc_id

  # Receiving data from Universal Forwarders and Heavy Forwarders
  ingress {
    description     = "Splunk receiving port"
    from_port       = 9997
    to_port         = 9997
    protocol        = "tcp"
    security_groups = [var.forwarder_sg_id]
  }

  # Replication between indexers in cluster
  ingress {
    description = "Indexer cluster replication"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    self        = true
  }

  # Splunk management port — search heads and cluster master
  ingress {
    description     = "Splunk management"
    from_port       = 8089
    to_port         = 8089
    protocol        = "tcp"
    security_groups = [var.search_head_sg_id, var.cluster_master_sg_id]
  }

  # Splunk web (internal only — behind ALB)
  ingress {
    description     = "Splunk web"
    from_port       = 8000
    to_port         = 8000
    protocol        = "tcp"
    security_groups = [var.alb_sg_id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(var.tags, { Name = "${local.indexer_name}-sg" })
}

# ─── EBS Volume (encrypted) ───────────────────────────────────────────────────
resource "aws_ebs_volume" "indexer_data" {
  count             = var.indexer_count
  availability_zone = var.availability_zones[count.index % length(var.availability_zones)]
  size              = var.indexer_data_volume_gb
  type              = "gp3"
  iops              = 3000
  throughput        = 125
  encrypted         = true
  kms_key_id        = var.kms_key_arn

  tags = merge(var.tags, {
    Name    = "${local.indexer_name}-data-${count.index + 1}"
    Purpose = "splunk-index-data"
  })
}

# ─── EC2 Instances ────────────────────────────────────────────────────────────
resource "aws_instance" "indexer" {
  count         = var.indexer_count
  ami           = var.ami_id
  instance_type = var.instance_type
  subnet_id     = var.private_subnet_ids[count.index % length(var.private_subnet_ids)]

  vpc_security_group_ids = [aws_security_group.indexer.id]
  iam_instance_profile   = var.iam_instance_profile

  # IMDSv2 required
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size           = 100
    volume_type           = "gp3"
    encrypted             = true
    kms_key_id            = var.kms_key_arn
    delete_on_termination = true
  }

  user_data = base64encode(templatefile("${path.module}/templates/indexer_userdata.sh.tpl", {
    splunk_cluster_master_ip = var.cluster_master_ip
    splunk_admin_password_param = "/splunk/${var.environment}/admin-password"
    splunk_replication_port  = 8080
    splunk_receiving_port    = 9997
    s3_smartstore_bucket     = var.smartstore_bucket
    environment              = var.environment
    indexer_index            = count.index + 1
  }))

  tags = merge(var.tags, {
    Name      = "${local.indexer_name}-${count.index + 1}"
    Role      = "splunk-indexer"
    SplunkRole = "indexer"
  })

  lifecycle {
    ignore_changes = [ami, user_data]
  }
}

# ─── Attach data volumes ──────────────────────────────────────────────────────
resource "aws_volume_attachment" "indexer_data" {
  count       = var.indexer_count
  device_name = "/dev/xvdf"
  volume_id   = aws_ebs_volume.indexer_data[count.index].id
  instance_id = aws_instance.indexer[count.index].id
}

# ─── Route53 internal DNS ─────────────────────────────────────────────────────
resource "aws_route53_record" "indexer" {
  count   = var.indexer_count
  zone_id = var.private_hosted_zone_id
  name    = "${local.indexer_name}-${count.index + 1}.${var.internal_domain}"
  type    = "A"
  ttl     = 60
  records = [aws_instance.indexer[count.index].private_ip]
}
