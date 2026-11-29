package cloudsentinel.logging

import rego.v1

deny contains msg if {
	input.resource_type == "audit_logging"
	input.configuration.logging_enabled == false
	msg := sprintf("Audit logging '%s' is disabled", [input.name])
}

deny contains msg if {
	input.resource_type == "encryption_key"
	input.configuration.rotation_enabled == false
	msg := sprintf("Customer managed key '%s' has automatic key rotation disabled", [input.name])
}
