"""Built-in demo buckets with known scores (offline, fictional).

- good:  hardened policy + settings (org-scoped role, HTTPS-only and
  encryption denies, Block Public Access, SSE-KMS, versioning + MFA
  delete, logging, lifecycle, Object Lock)
- mixed: public read on a public/ prefix with no org condition,
  cross-account write scoped only by SourceAccount (no ExternalId/
  org condition), BlockPublicPolicy off (for the public read)
- bad:   Principal * with s3:* on *, NotPrincipal/NotAction allows,
  public ACL, wildcard CORS, website hosting, everything else off
"""
import json

from checker import audit_text

GOOD_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "AppRoleReadWriteReports", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::111122223333:role/app-server"},
         "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": "arn:aws:s3:::kadim-private-data/reports/*",
         "Condition": {
             "StringEquals": {
                 "aws:PrincipalOrgID": "o-exampleorg1",
                 "s3:x-amz-server-side-encryption": "aws:kms",
                 "s3:x-amz-server-side-encryption-aws-kms-key-id":
                     "arn:aws:kms:eu-west-1:111122223333:key/example-key-id"},
             "Bool": {"aws:SecureTransport": "true"}}},
        {"Sid": "AppRoleListReports", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::111122223333:role/app-server"},
         "Action": "s3:ListBucket",
         "Resource": "arn:aws:s3:::kadim-private-data",
         "Condition": {
             "StringEquals": {"aws:PrincipalOrgID": "o-exampleorg1"},
             "StringLike": {"s3:prefix": ["reports/*"]}}},
        {"Sid": "DenyInsecureTransport", "Effect": "Deny",
         "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::kadim-private-data",
                      "arn:aws:s3:::kadim-private-data/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Sid": "DenyWrongEncryption", "Effect": "Deny",
         "Principal": "*", "Action": "s3:PutObject",
         "Resource": "arn:aws:s3:::kadim-private-data/*",
         "Condition": {"StringNotEquals": {
             "s3:x-amz-server-side-encryption": "aws:kms"}}},
    ],
}
GOOD_SETTINGS = {
    "bucket_name": "kadim-private-data",
    "owner_account_id": "111122223333",
    "public_access_block": {"block_public_acls": True,
                            "ignore_public_acls": True,
                            "block_public_policy": True,
                            "restrict_public_buckets": True},
    "encryption": {"enabled": True, "type": "aws:kms",
                   "kms_key_id": "arn:aws:kms:eu-west-1:111122223333:key/"
                                 "example-key-id",
                   "bucket_key_enabled": True},
    "versioning": {"enabled": True, "mfa_delete": True},
    "logging": {"enabled": True, "target_bucket": "kadim-access-logs",
                "target_prefix": "logs/kadim-private-data/"},
    "lifecycle": {"enabled": True,
                  "abort_incomplete_multipart_upload_days": 7,
                  "noncurrent_version_expiration_days": 90},
    "acl_grants": [],
    "cors_rules": [{"allowed_origins": ["https://example.com"],
                    "allowed_methods": ["GET"]}],
    "object_lock_enabled": True,
    "object_ownership": "BucketOwnerEnforced",
    "website_hosting_enabled": False,
}

MIXED_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "PublicReadImages", "Effect": "Allow", "Principal": "*",
         "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::kadim-public-assets/public/*"},
        {"Sid": "PartnerUpload", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
         "Action": ["s3:PutObject", "s3:GetObject"],
         "Resource": "arn:aws:s3:::kadim-public-assets/uploads/*",
         "Condition": {"StringEquals": {"aws:SourceAccount": "999988887777"}}},
        {"Sid": "DenyInsecureTransport", "Effect": "Deny",
         "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::kadim-public-assets",
                      "arn:aws:s3:::kadim-public-assets/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Sid": "DenyWrongEncryption", "Effect": "Deny",
         "Principal": "*", "Action": "s3:PutObject",
         "Resource": "arn:aws:s3:::kadim-public-assets/*",
         "Condition": {"StringNotEquals": {
             "s3:x-amz-server-side-encryption": "aws:kms"}}},
        {"Sid": "OwnRoleRead", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::111122223333:role/app-server"},
         "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::kadim-public-assets/private/*",
         "Condition": {"StringEquals":
                       {"aws:PrincipalOrgID": "o-exampleorg1"}}},
    ],
}
MIXED_SETTINGS = {
    "bucket_name": "kadim-public-assets",
    "owner_account_id": "111122223333",
    "public_access_block": {"block_public_acls": True,
                            "ignore_public_acls": True,
                            "block_public_policy": False,
                            "restrict_public_buckets": True},
    "encryption": {"enabled": True, "type": "aws:kms",
                   "kms_key_id": "arn:aws:kms:eu-west-1:111122223333:key/"
                                 "example-key-id",
                   "bucket_key_enabled": True},
    "versioning": {"enabled": True, "mfa_delete": True},
    "logging": {"enabled": True, "target_bucket": "kadim-access-logs",
                "target_prefix": "logs/kadim-public-assets/"},
    "lifecycle": {"enabled": True,
                  "abort_incomplete_multipart_upload_days": 7,
                  "noncurrent_version_expiration_days": 90},
    "object_lock_enabled": True,
    "object_ownership": "BucketOwnerEnforced",
}

BAD_POLICY = {
    "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:*",
         "Resource": "*"},
        {"Effect": "Allow",
         "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:user/old-admin"},
         "NotAction": "s3:GetObject",
         "Resource": "arn:aws:s3:::kadim-open-bucket/*"},
        {"Effect": "Allow", "Principal": "*",
         "Action": ["s3:ListBucket", "s3:DeleteObject", "s3:PutObject"],
         "Resource": ["arn:aws:s3:::kadim-open-bucket",
                      "arn:aws:s3:::kadim-open-bucket/*"],
         "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"},
                       "Bool": {"aws:SecureTransport": "false"}}},
    ],
}
BAD_SETTINGS = {
    "bucket_name": "kadim-open-bucket",
    "owner_account_id": "111122223333",
    "public_access_block": {"block_public_acls": False,
                            "ignore_public_acls": False,
                            "block_public_policy": False,
                            "restrict_public_buckets": False},
    "encryption": {"enabled": False},
    "versioning": {"enabled": False, "mfa_delete": False},
    "logging": {"enabled": False},
    "lifecycle": {"enabled": False},
    "acl_grants": ["http://acs.amazonaws.com/groups/global/AllUsers "
                   "FULL_CONTROL",
                   "http://acs.amazonaws.com/groups/global/"
                   "AuthenticatedUsers READ"],
    "cors_rules": [{"allowed_origins": ["*"],
                    "allowed_methods": ["GET", "PUT", "DELETE"]}],
    "object_lock_enabled": False,
    "object_ownership": "ObjectWriter",
    "website_hosting_enabled": True,
}

DEMO_BUCKETS = {
    "good": ("Demo: hardened bucket (good)",
             json.dumps(GOOD_POLICY, indent=2),
             json.dumps(GOOD_SETTINGS, indent=2)),
    "mixed": ("Demo: partly hardened bucket (mixed)",
              json.dumps(MIXED_POLICY, indent=2),
              json.dumps(MIXED_SETTINGS, indent=2)),
    "bad": ("Demo: dangerous bucket (bad)",
            json.dumps(BAD_POLICY, indent=2),
            json.dumps(BAD_SETTINGS, indent=2)),
}
# alias matching sibling projects' naming
DEMO_CONFIGS = DEMO_BUCKETS


def run_demo(key):
    entry = DEMO_BUCKETS.get(key)
    if entry is None:
        return None
    name, policy_text, settings_text = entry
    result = audit_text(policy_text, name, settings_text=settings_text)
    result["demo_key"] = key
    return result
