variable "name" {
  description = "Name used for the Lambda function, IAM role, log group and EventBridge rule."
  type        = string
  default     = "guardduty-triage"
}

variable "slack_webhook_parameter" {
  description = "Name of the SSM SecureString parameter that holds the Slack webhook URL, e.g. /security/slack-webhook."
  type        = string
}

variable "webhook_kms_key_arn" {
  description = "Customer managed KMS key that encrypts the webhook parameter. Leave null when the parameter uses the AWS managed aws/ssm key."
  type        = string
  default     = null
}

variable "min_severity" {
  description = "Only findings at or above this GuardDuty score invoke the function (4 = Medium and up)."
  type        = number
  default     = 4

  validation {
    condition     = var.min_severity >= 1 && var.min_severity <= 10
    error_message = "min_severity must be between 1 and 10."
  }
}

variable "isolation_mode" {
  description = "EC2 containment for high-severity instance findings: off, dry-run (log only) or enforce."
  type        = string
  default     = "dry-run"

  validation {
    condition     = contains(["off", "dry-run", "enforce"], var.isolation_mode)
    error_message = "isolation_mode must be off, dry-run or enforce."
  }
}

variable "credential_mode" {
  description = "Containment for leaked or misused access keys: off, dry-run (log only) or enforce (deactivate user keys, revoke role sessions)."
  type        = string
  default     = "dry-run"

  validation {
    condition     = contains(["off", "dry-run", "enforce"], var.credential_mode)
    error_message = "credential_mode must be off, dry-run or enforce."
  }
}

variable "credential_min_severity" {
  description = "Contain credentials only for findings at or above this score (7 = High and up)."
  type        = number
  default     = 7
}

variable "s3_mode" {
  description = "Containment for publicly exposed S3 buckets: off, dry-run (log only) or enforce (turn on Block Public Access for the bucket)."
  type        = string
  default     = "dry-run"

  validation {
    condition     = contains(["off", "dry-run", "enforce"], var.s3_mode)
    error_message = "s3_mode must be off, dry-run or enforce."
  }
}

variable "s3_min_severity" {
  description = "Contain buckets only for findings at or above this score (7 = High and up)."
  type        = number
  default     = 7

  validation {
    condition     = var.s3_min_severity >= 1 && var.s3_min_severity <= 10
    error_message = "s3_min_severity must be between 1 and 10."
  }
}

variable "isolation_min_severity" {
  description = "Isolate instances only for findings at or above this score (7 = High and up)."
  type        = number
  default     = 7
}

variable "triage_rules" {
  description = "Suppression and routing rules passed to the function as TRIAGE_RULES (see docs/rules.md)."
  type        = any
  default     = {}
}

variable "route_webhook_parameters" {
  description = "Extra SSM parameter names used by routes in triage_rules; the function may read these."
  type        = list(string)
  default     = []
}

variable "enable_dedup" {
  description = "Create a DynamoDB table and stop repeat notifications for the same finding."
  type        = bool
  default     = true
}

variable "dedup_window_hours" {
  description = "Re-notify an unchanged finding at most this often."
  type        = number
  default     = 6
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the function."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Tags applied to every resource through the provider's default_tags."
  type        = map(string)
  default = {
    Project = "guardduty-auto-triage"
  }
}

variable "jira_base_url" {
  description = "Jira Cloud site, e.g. https://acme.atlassian.net. Leave null to turn Jira tickets off."
  type        = string
  default     = null

  validation {
    condition     = var.jira_base_url == null || can(regex("^https://[^/]+/?$", var.jira_base_url))
    error_message = "jira_base_url must be an https:// site URL with no path, e.g. https://acme.atlassian.net."
  }
}

variable "jira_project_key" {
  description = "Project key for GuardDuty tickets, e.g. SEC."
  type        = string
  default     = null

  validation {
    condition     = var.jira_project_key == null || can(regex("^[A-Z][A-Z0-9_]+$", var.jira_project_key))
    error_message = "jira_project_key must be an uppercase Jira project key such as SEC."
  }
}

variable "jira_credentials_parameter" {
  description = "SSM SecureString holding {\"email\": \"...\", \"api_token\": \"...\"} for the Jira API."
  type        = string
  default     = null
}

variable "jira_issue_type" {
  description = "Issue type to create."
  type        = string
  default     = "Task"
}

variable "jira_min_severity" {
  description = "Create tickets only for findings at or above this score (7 = High and up)."
  type        = number
  default     = 7

  validation {
    condition     = var.jira_min_severity >= 1 && var.jira_min_severity <= 10
    error_message = "jira_min_severity must be between 1 and 10."
  }
}

variable "jira_labels" {
  description = "Labels added to every ticket (a severity-<band> label is always added)."
  type        = list(string)
  default     = ["guardduty"]
}

variable "jira_set_priority" {
  description = "Map severity bands to Jira priorities Highest/High/Medium/Low (the project must use those names)."
  type        = bool
  default     = false
}
