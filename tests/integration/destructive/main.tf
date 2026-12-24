terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
variable "aws_access_key" { type = string }
variable "aws_secret_key" { type = string }
provider "aws" {
  region                      = "us-east-1"
  access_key                  = var.aws_access_key
  secret_key                  = var.aws_secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
# Intentionally empty: the committed state fixture holds an
# aws_db_instance that this configuration no longer declares, so the
# plan (with -refresh=false, fully offline) is a destroy.
