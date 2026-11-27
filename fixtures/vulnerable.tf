# VULNERABLE Terraform fixture -- test data only.
resource "aws_security_group" "open" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]   # F-18
  }
}

resource "aws_s3_bucket" "public" {
  acl = "public-read"             # F-19
}

resource "aws_s3_bucket_public_access_block" "off" {
  block_public_acls   = false     # F-20
  block_public_policy = false     # F-20
}

resource "aws_db_instance" "db" {
  storage_encrypted   = false     # F-21
  publicly_accessible = true      # F-23
}

resource "aws_iam_policy" "wide" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["*"]            # F-22
      Resource = "*"
    }]
  })
}
