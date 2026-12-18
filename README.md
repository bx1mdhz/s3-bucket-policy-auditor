# S3 Bucket Policy Auditor

Offline, defensive audit of an AWS S3 bucket **you own**. Paste your bucket
policy JSON — and optionally a bucket settings JSON (public access block,
encryption, versioning, logging, MFA delete, lifecycle, ACLs, CORS) — and
get a 0–100 score, a letter grade, and findings with severity, the statement
each one refers to, evidence, and a concrete fix.

> ⚠️ **Legal / safety:** Only audit buckets you own or have written
> permission to test. This tool is defensive and fully offline: it never
> calls AWS, never uses the network, and never needs credentials. Your raw
> policy is not stored — history keeps only the summary and findings.

## Input

- **Bucket policy JSON** — the standard policy document
  (`{"Version": "2012-10-17", "Statement": [...]}`). A single statement
  object (not a list) and wrappers like `{"Policy": {...}}` are tolerated.
- **Bucket settings JSON (optional)** — flexible keys, including shapes
  copied from AWS CLI output (`PublicAccessBlockConfiguration`,
  `ServerSideEncryptionConfiguration`, `VersioningConfiguration`,
  `LoggingEnabled`, `LifecycleConfiguration`). Example:

```json
{
  "bucket_name": "my-bucket",
  "owner_account_id": "111122223333",
  "public_access_block": {"block_public_acls": true,
    "ignore_public_acls": true, "block_public_policy": true,
    "restrict_public_buckets": true},
  "encryption": {"enabled": true, "type": "aws:kms",
    "kms_key_id": "arn:aws:kms:...:key/...", "bucket_key_enabled": true},
  "versioning": {"enabled": true, "mfa_delete": true},
  "logging": {"enabled": true, "target_bucket": "my-logs",
    "target_prefix": "logs/my-bucket/"},
  "lifecycle": {"enabled": true,
    "abort_incomplete_multipart_upload_days": 7,
    "noncurrent_version_expiration_days": 90},
  "object_lock_enabled": true,
  "object_ownership": "BucketOwnerEnforced"
}
```

Without settings, policy checks still run and one low finding notes that
bucket settings could not be verified.

## What it checks

Policy statements:

- Public principal `*`: public read / write / delete / list / bucket-admin,
  and public grants with no `aws:PrincipalOrgID` / `aws:SourceOrg` condition
- Wildcard actions (`s3:*`, `*`) and wildcard patterns (`s3:Get*`)
- Wildcard resources (`*`, `arn:aws:s3:::*`) and public `bucket/*`
- `NotPrincipal`, `NotAction`, `NotResource` in Allow statements
- Cross-account principals (vs `owner_account_id`) with no scoping
  condition, or scoped without an `aws:ExternalId` / organisation condition
- Sensitive delete/admin actions granted with no condition
- Weak conditions: `aws:SourceIp` `0.0.0.0/0` or very broad CIDRs,
  `aws:SecureTransport=false` in an Allow, Referer/UserAgent-only
  conditions, wildcard `s3:prefix`
- `PutObject` allowed with no encryption condition and no default
  encryption; SSE-KMS with no pinned key
- Missing HTTPS-only deny (`aws:SecureTransport=false`) and missing
  wrong-encryption deny
- Missing/old `Version`, missing or duplicate `Sid`, missing
  Effect/Action/Resource/Principal, empty statement list

Bucket settings (when provided):

- Each of the four Block Public Access settings
- Default encryption off, SSE-S3 vs SSE-KMS, missing KMS key id,
  S3 Bucket Key off
- Versioning off/suspended, MFA Delete off
- Server access logging off, logging to the same bucket, no prefix
- Lifecycle missing, no abort-incomplete-multipart rule, no noncurrent
  version expiration
- Public ACL grants (`AllUsers`, `AuthenticatedUsers`), Object Ownership
  not `BucketOwnerEnforced`
- CORS wildcard origin (worse with PUT/POST/DELETE), static website
  hosting enabled, Object Lock off

## Demo scores (known, tested)

| Demo | Score | Grade | What it shows |
|------|-------|-------|---------------|
| `good` | **100/100** | A | Org-scoped role, HTTPS-only + encryption denies, Block Public Access, SSE-KMS, versioning + MFA delete, logging, lifecycle, Object Lock |
| `mixed` | **58/100** | D | Public read on `public/*` with no org condition, cross-account write scoped only by `aws:SourceAccount`, `BlockPublicPolicy` off |
| `bad` | **0/100** | F | `Principal *` + `s3:*` on `*`, `NotPrincipal`/`NotAction`, public ACL, wildcard CORS, website hosting, everything else off |

## Run it

```bash
pip install -r requirements.txt

# Web UI on http://127.0.0.1:3131
python app.py

# CLI
python cli.py --demo good
python cli.py --demo mixed --no-save
python cli.py --file policy.json --settings settings.json --out report.md
python cli.py --file policy.json
python cli.py --list          # saved audit history (summary only)
python cli.py --list-demos
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

## How scoring works

Start at 100, subtract points per finding (critical/high/medium/low rules
deduct between 4 and 25 points depending on impact; the exact deduction is
shown in the code next to each rule), floor at 0.
Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.

## Limitations

- Static analysis of the pasted JSON only: it cannot see IAM policies,
  SCPs, permission boundaries, VPC endpoint policies, access points, or
  whether the settings JSON still matches the real bucket. A clean score
  does not prove a bucket is safe.
- Cross-account detection needs `owner_account_id` in the settings;
  without it, named principals are not assumed to be external.
- One score for the whole bucket: a single bad statement can drag down
  an otherwise clean bucket. Read the per-statement findings, not just
  the number.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 KADIM Mohamed.

BY: KADIM Mohamed
