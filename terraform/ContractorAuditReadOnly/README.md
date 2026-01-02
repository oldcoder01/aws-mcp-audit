# ContractorAuditReadOnly (Terraform module)

Creates a client-owned IAM role:
- Trust: your contractor principal ARN
- Condition: requires ExternalId
- Permissions: AWS managed SecurityAudit (+ optional ViewOnlyAccess)
- Optional: Cost Explorer read permissions (toggle)

## Usage
```hcl
module "contractor_audit" {
  source = "./terraform/ContractorAuditReadOnly"

  contractor_principal_arn = "arn:aws:iam::<YOUR_CONTRACTOR_ACCOUNT_ID>:role/<YourRole>"
  external_id              = "a-unique-per-client-external-id"

  attach_view_only    = true
  enable_cost_explorer = false
}
```
