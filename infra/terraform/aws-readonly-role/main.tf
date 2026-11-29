terraform {
  required_version = ">= 1.5.0"
}

variable "cloudsentinel_aws_account_id" {
  type        = string
  description = "AWS Account ID hosting CloudSentinel scanner workers"
}

variable "external_id" {
  type        = string
  description = "Unique ExternalId assigned by CloudSentinel for confused-deputy protection"
}

resource "aws_iam_role" "cloudsentinel_readonly" {
  name = "CloudSentinelReadOnlyScannerRole"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.cloudsentinel_aws_account_id}:root"
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.external_id
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.cloudsentinel_readonly.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

output "role_arn" {
  value = aws_iam_role.cloudsentinel_readonly.arn
}
