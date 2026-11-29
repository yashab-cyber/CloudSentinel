package cloudsentinel.storage

import rego.v1

deny contains msg if {
	input.resource_type == "storage_bucket"
	input.is_public == true
	msg := sprintf("Storage bucket '%s' permits public network or anonymous access", [input.name])
}

deny contains msg if {
	input.resource_type == "storage_bucket"
	input.configuration.encryption_enabled == false
	msg := sprintf("Storage bucket '%s' does not enforce server-side encryption", [input.name])
}

deny contains msg if {
	input.resource_type == "storage_bucket"
	input.configuration.logging_enabled == false
	msg := sprintf("Storage bucket '%s' has access logging disabled", [input.name])
}
