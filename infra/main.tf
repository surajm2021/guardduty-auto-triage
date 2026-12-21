data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  ssm_prefix = "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.name}:${local.account_id}:parameter"
  webhook_parameter_arns = [
    for name in concat([var.slack_webhook_parameter], var.route_webhook_parameters) :
    "${local.ssm_prefix}/${trimprefix(name, "/")}"
  ]

  jira_enabled = var.jira_base_url != null

  jira_settings = {
    JIRA_BASE_URL              = var.jira_base_url != null ? var.jira_base_url : ""
    JIRA_PROJECT_KEY           = var.jira_project_key != null ? var.jira_project_key : ""
    JIRA_CREDENTIALS_PARAMETER = var.jira_credentials_parameter != null ? var.jira_credentials_parameter : ""
    JIRA_ISSUE_TYPE            = var.jira_issue_type
    JIRA_MIN_SEVERITY          = tostring(var.jira_min_severity)
    JIRA_LABELS                = join(",", var.jira_labels)
    JIRA_SET_PRIORITY          = tostring(var.jira_set_priority)
  }

  # Only set the JIRA_* variables when Jira is turned on.
  jira_environment = { for name, value in local.jira_settings : name => value if local.jira_enabled }
}

# The function only needs the standard library and the runtime's boto3,
# so the package is just the src/ directory.
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/build/lambda.zip"
}

resource "aws_dynamodb_table" "dedup" {
  count = var.enable_dedup ? 1 : 0

  name         = "${var.name}-dedup"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "finding_id"

  attribute {
    name = "finding_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = var.name
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  statement {
    sid       = "ReadWebhooks"
    actions   = ["ssm:GetParameter"]
    resources = local.webhook_parameter_arns
  }

  dynamic "statement" {
    for_each = local.jira_enabled ? [1] : []

    content {
      sid       = "ReadJiraCredentials"
      actions   = ["ssm:GetParameter"]
      resources = ["${local.ssm_prefix}/${trimprefix(var.jira_credentials_parameter, "/")}"]
    }
  }

  dynamic "statement" {
    for_each = var.webhook_kms_key_arn == null ? [] : [var.webhook_kms_key_arn]

    content {
      sid       = "DecryptWebhook"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }

  dynamic "statement" {
    for_each = var.enable_dedup ? [1] : []

    content {
      sid       = "DedupState"
      actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
      resources = [aws_dynamodb_table.dedup[0].arn]
    }
  }

  dynamic "statement" {
    for_each = var.credential_mode == "enforce" ? [1] : []

    content {
      sid = "ContainCredentials"
      actions = [
        "iam:UpdateAccessKey",
        "iam:TagUser",
        "iam:PutRolePolicy",
      ]
      resources = [
        "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:user/*",
        "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/*",
      ]
    }
  }

  dynamic "statement" {
    for_each = var.s3_mode == "off" ? [] : [1]

    content {
      sid       = "ReadBucketForContainment"
      actions   = ["s3:GetBucketPublicAccessBlock", "s3:GetBucketTagging"]
      resources = ["arn:${data.aws_partition.current.partition}:s3:::*"]
    }
  }

  dynamic "statement" {
    for_each = var.s3_mode == "enforce" ? [1] : []

    content {
      sid       = "BlockPublicBucket"
      actions   = ["s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging"]
      resources = ["arn:${data.aws_partition.current.partition}:s3:::*"]
    }
  }

  dynamic "statement" {
    for_each = var.isolation_mode == "off" ? [] : [1]

    content {
      sid       = "DescribeForIsolation"
      actions   = ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups"]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.isolation_mode == "enforce" ? [1] : []

    content {
      sid = "IsolateInstances"
      actions = [
        "ec2:CreateSecurityGroup",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifyNetworkInterfaceAttribute",
        "ec2:CreateTags",
      ]
      resources = ["*"]
    }
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "${var.name}-permissions"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

resource "aws_lambda_function" "triage" {
  function_name    = var.name
  description      = "Triage GuardDuty findings and notify Slack"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "triage.handler.lambda_handler"
  architectures    = ["arm64"]
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = merge({
      SLACK_WEBHOOK_PARAMETER = var.slack_webhook_parameter
      MIN_SEVERITY            = tostring(var.min_severity)
      ISOLATION_MODE          = var.isolation_mode
      ISOLATION_MIN_SEVERITY  = tostring(var.isolation_min_severity)
      CREDENTIAL_MODE         = var.credential_mode
      CREDENTIAL_MIN_SEVERITY = tostring(var.credential_min_severity)
      S3_MODE                 = var.s3_mode
      S3_MIN_SEVERITY         = tostring(var.s3_min_severity)
      TRIAGE_RULES            = jsonencode(var.triage_rules)
      DEDUP_TABLE             = var.enable_dedup ? aws_dynamodb_table.dedup[0].name : ""
      DEDUP_WINDOW_HOURS      = tostring(var.dedup_window_hours)
    }, local.jira_environment)
  }

  lifecycle {
    precondition {
      condition     = !local.jira_enabled || (var.jira_project_key != null && var.jira_credentials_parameter != null)
      error_message = "jira_base_url needs jira_project_key and jira_credentials_parameter as well."
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

resource "aws_cloudwatch_event_rule" "findings" {
  name        = var.name
  description = "GuardDuty findings with severity >= ${var.min_severity}"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", var.min_severity] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.findings.name
  arn  = aws_lambda_function.triage.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.triage.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.findings.arn
}
