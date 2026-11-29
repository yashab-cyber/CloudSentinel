package cloudsentinel.database

import rego.v1

deny contains msg if {
	input.resource_type == "database"
	input.configuration.publicly_accessible == true
	msg := sprintf("Database '%s' is publicly accessible", [input.name])
}

deny contains msg if {
	input.resource_type == "database"
	input.configuration.storage_encrypted == false
	msg := sprintf("Database '%s' does not have storage encryption enabled", [input.name])
}
