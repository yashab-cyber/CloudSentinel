terraform {
  required_version = ">= 1.5.0"
}

variable "subscription_id" {
  type = string
}

resource "azuread_application" "cloudsentinel" {
  display_name = "CloudSentinel-ReadOnly-Scanner"
}

resource "azuread_service_principal" "cloudsentinel" {
  client_id = azuread_application.cloudsentinel.client_id
}

resource "azurerm_role_assignment" "reader" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Security Reader"
  principal_id         = azuread_service_principal.cloudsentinel.object_id
}
