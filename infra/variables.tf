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
