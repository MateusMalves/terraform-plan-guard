terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
# Offline plan: fake static keys only so the provider configures without
# AWS; every validation that would call AWS is skipped. No real account,
# no apply. The guard itself flags static keys in provider blocks when
# they are literals in real code -- here they come from variables.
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
resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  tags = { Environment = "prod", Owner = "platform" }
}
resource "aws_s3_bucket" "data" {
  bucket = "tpg-safe-example-bucket"
  acl    = "private" # explicit, so the value is known at plan time
  tags   = { Environment = "prod", Owner = "platform" }
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_iam_policy" "scoped" {
  name = "scoped"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::tpg-safe-example-bucket/*"]
    }]
  })
}
