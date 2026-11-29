package cloudsentinel.iam

import rego.v1

deny contains msg if {
	input.resource_type == "iam_user"
	input.configuration.has_console_access == true
	input.configuration.mfa_enabled == false
	msg := sprintf("IAM console user '%s' does not have MFA enabled", [input.name])
}

deny contains msg if {
	input.resource_type == "iam_role"
	some stmt in input.configuration.trust_policy.Statement
	stmt.Effect == "Allow"
	stmt.Principal == "*"
	not stmt.Condition
	msg := sprintf("IAM role '%s' allows public assumption without a Condition", [input.name])
}
