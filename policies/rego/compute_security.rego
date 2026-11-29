package cloudsentinel.compute

import rego.v1

deny contains msg if {
	input.resource_type == "vm"
	input.provider == "aws"
	input.configuration.imdsv2_required == false
	msg := sprintf("EC2 instance '%s' permits unrestricted IMDSv1 metadata access", [input.name])
}

deny contains msg if {
	input.resource_type == "block_volume"
	input.configuration.encrypted == false
	msg := sprintf("Block volume '%s' is not encrypted at rest", [input.name])
}
