output "function_name" {
  description = "Name of the triage Lambda function."
  value       = aws_lambda_function.triage.function_name
}

output "function_arn" {
  description = "ARN of the triage Lambda function."
  value       = aws_lambda_function.triage.arn
}

output "event_rule_arn" {
  description = "ARN of the EventBridge rule that forwards GuardDuty findings."
  value       = aws_cloudwatch_event_rule.findings.arn
}

output "dedup_table_name" {
  description = "DynamoDB table that tracks notified findings (null when dedup is disabled)."
  value       = var.enable_dedup ? aws_dynamodb_table.dedup[0].name : null
}
