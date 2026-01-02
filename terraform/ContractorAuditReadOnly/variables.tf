variable "contractor_principal_arn" { type = string }
variable "external_id" { type = string, sensitive = true }

variable "role_name" { type = string, default = "ContractorAuditReadOnly" }
variable "max_session_duration" { type = number, default = 3600 }

variable "attach_view_only" { type = bool, default = false }
variable "enable_cost_explorer" { type = bool, default = false }
