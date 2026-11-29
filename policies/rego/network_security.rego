package cloudsentinel.network

import rego.v1

sensitive_ports := {22, 3389, 3306, 5432, 1433, 27017, 6379}

deny contains msg if {
	input.resource_type in {"security_group", "firewall"}
	some rule in input.configuration.ingress_rules
	some cidr in rule.cidrs
	cidr in {"0.0.0.0/0", "::/0"}
	some port in sensitive_ports
	rule.from_port <= port
	rule.to_port >= port
	msg := sprintf("Network policy '%s' exposes sensitive port %d to %s", [input.name, port, cidr])
}
