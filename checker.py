"""S3 Bucket Policy Auditor — offline, defensive analysis of your own bucket.

Only audit buckets you own or have written permission to test. This module
never calls AWS, never uses the network, and never needs credentials: it
parses a bucket-policy JSON document (and, optionally, a bucket-settings
JSON document describing public-access block, encryption, versioning,
logging, MFA delete, lifecycle, ACLs, CORS, ...) that you paste or load
from a local file, and checks them statically.
"""
import json
import re

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 4}

READ_ACTIONS = {"s3:getobject", "s3:getobjectversion", "s3:getobjecttagging",
                "s3:getobjectacl", "s3:getobjecttorrent"}
LIST_ACTIONS = {"s3:listbucket", "s3:listbucketversions",
                "s3:listallmybuckets", "s3:listbucketmultipartuploads"}
WRITE_ACTIONS = {"s3:putobject", "s3:putobjecttagging", "s3:restoreobject",
                 "s3:replicateobject", "s3:abortmultipartupload",
                 "s3:listmultipartuploadparts"}
DELETE_ACTIONS = {"s3:deleteobject", "s3:deleteobjectversion",
                  "s3:deleteobjecttagging", "s3:deleteobjectversiontagging"}
ADMIN_ACTIONS = {"s3:putbucketpolicy", "s3:deletebucketpolicy",
                 "s3:putbucketacl", "s3:putobjectacl", "s3:deletebucket",
                 "s3:putbucketpublicaccessblock", "s3:putencryptionconfiguration",
                 "s3:putbucketversioning", "s3:putlifecycleconfiguration",
                 "s3:putbucketlogging", "s3:putbucketcors",
                 "s3:putbucketwebsite", "s3:putreplicationconfiguration",
                 "s3:bypassgovernanceretention", "s3:putobjectretention",
                 "s3:putobjectlegalhold"}
SENSITIVE_ACTIONS = DELETE_ACTIONS | ADMIN_ACTIONS
ORG_CONDITION_KEYS = {"aws:sourceorg", "aws:principalorgid",
                      "aws:sourceorgid", "aws:principalorgpaths"}
SCOPING_CONDITION_KEYS = ORG_CONDITION_KEYS | {
    "aws:sourcearn", "aws:sourceaccount", "aws:externalid",
    "aws:principalarn", "aws:principalaccount", "aws:userid",
    "aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:principaltype"}
ENCRYPTION_CONDITION_KEYS = {"s3:x-amz-server-side-encryption",
                             "s3:x-amz-server-side-encryption-aws-kms-key-id"}


def _finding(rule, severity, points, title, detail, evidence, fix, resource):
    return {"id": rule, "severity": severity, "points": points,
            "title": title, "detail": detail, "evidence": evidence,
            "fix": fix, "resource": resource}


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _truthy(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "on", "enabled",
                                          "enable", "y")
    return bool(value)


def _get_ci(mapping, *names, default=None):
    """Case-insensitive lookup trying several key spellings."""
    if not isinstance(mapping, dict):
        return default
    lower = {str(k).lower(): v for k, v in mapping.items()}
    for name in names:
        if name.lower() in lower:
            return lower[name.lower()]
    return default


# --------------------------------------------------------------------------
# Parsing: bucket policy
# --------------------------------------------------------------------------

def parse_policy(policy):
    """Accept a policy dict or JSON string; return the dict (validated)."""
    if isinstance(policy, str):
        text = policy.strip()
        if not text:
            raise ValueError("empty bucket policy input")
        try:
            policy = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"bucket policy is not valid JSON: {e}") from e
    if not isinstance(policy, dict):
        raise ValueError("bucket policy must be a JSON object")
    # Tolerate wrappers such as {"Policy": {...}} / {"policy": "{...}"}
    inner = _get_ci(policy, "policy", "bucket_policy", "bucketpolicy")
    if inner is not None and _get_ci(policy, "statement") is None:
        return parse_policy(inner)
    return policy


def statements_of(policy):
    raw = _get_ci(policy, "statement", "statements", default=[])
    return [s for s in _as_list(raw) if isinstance(s, dict)]


def principal_values(statement):
    """Flatten Principal into a list of strings ('*' kept as-is)."""
    principal = _get_ci(statement, "principal")
    values = []
    if principal is None:
        return values
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        for vals in principal.values():
            values.extend(str(v) for v in _as_list(vals))
    elif isinstance(principal, list):
        values.extend(str(v) for v in principal)
    return values


def is_public_principal(statement):
    return any(v.strip() == "*" for v in principal_values(statement))


def account_of(principal_value):
    """Extract the 12-digit account id from an ARN / bare account id."""
    text = str(principal_value).strip()
    m = re.search(r"arn:aws[^:]*:[^:]*:[^:]*:(\d{12}):", text)
    if m:
        return m.group(1)
    if re.fullmatch(r"\d{12}", text):
        return text
    return None


def actions_of(statement):
    raw = _get_ci(statement, "action", "actions", default=[])
    return [str(a).strip() for a in _as_list(raw) if str(a).strip()]


def not_actions_of(statement):
    raw = _get_ci(statement, "notaction", "not_action", default=[])
    return [str(a).strip() for a in _as_list(raw) if str(a).strip()]


def resources_of(statement):
    raw = _get_ci(statement, "resource", "resources", default=[])
    return [str(r).strip() for r in _as_list(raw) if str(r).strip()]


def condition_map(statement):
    """Flatten Condition into {lowercase-key: [string values]}."""
    cond = _get_ci(statement, "condition", default={}) or {}
    flat = {}
    if not isinstance(cond, dict):
        return flat
    for operator, pairs in cond.items():
        if not isinstance(pairs, dict):
            continue
        for key, vals in pairs.items():
            flat.setdefault(str(key).lower(), []).extend(
                str(v) for v in _as_list(vals))
            flat.setdefault(f"__op__:{str(key).lower()}", []).append(
                str(operator))
    return flat


def _action_matches(action, wanted):
    """True if a (possibly wildcard) action grants any wanted action."""
    a = action.strip().lower()
    if a in ("*", "s3:*"):
        return True
    if "*" in a:
        pattern = "^" + re.escape(a).replace(r"\*", ".*") + "$"
        return any(re.match(pattern, w) for w in wanted)
    return a in wanted


def grants(statement, wanted):
    return any(_action_matches(a, wanted) for a in actions_of(statement))


def has_wildcard_action(statement):
    return any(a.strip().lower() in ("*", "s3:*")
               for a in actions_of(statement))


def has_partial_wildcard_action(statement):
    return any("*" in a and a.strip().lower() not in ("*", "s3:*")
               for a in actions_of(statement))


def statement_label(statement, index):
    sid = _get_ci(statement, "sid")
    return f"Statement {index + 1}" + (f" ({sid})" if sid else "")


# --------------------------------------------------------------------------
# Parsing: optional bucket settings (flexible shapes, incl. AWS CLI output)
# --------------------------------------------------------------------------

def parse_settings(settings):
    """Normalise optional bucket settings; None/empty -> None."""
    if settings is None:
        return None
    if isinstance(settings, str):
        text = settings.strip()
        if not text:
            return None
        try:
            settings = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"bucket settings are not valid JSON: {e}") from e
    if not isinstance(settings, dict):
        raise ValueError("bucket settings must be a JSON object")
    if not settings:
        return None
    s = settings

    pab_raw = _get_ci(s, "public_access_block", "publicaccessblock",
                      "public_access_block_configuration",
                      "PublicAccessBlockConfiguration", default={}) or {}
    if isinstance(pab_raw, bool):
        pab = {k: pab_raw for k in ("block_public_acls", "ignore_public_acls",
                                     "block_public_policy",
                                     "restrict_public_buckets")}
    else:
        pab = {
            "block_public_acls": _truthy(_get_ci(
                pab_raw, "block_public_acls", "BlockPublicAcls", default=False)),
            "ignore_public_acls": _truthy(_get_ci(
                pab_raw, "ignore_public_acls", "IgnorePublicAcls", default=False)),
            "block_public_policy": _truthy(_get_ci(
                pab_raw, "block_public_policy", "BlockPublicPolicy", default=False)),
            "restrict_public_buckets": _truthy(_get_ci(
                pab_raw, "restrict_public_buckets", "RestrictPublicBuckets",
                default=False)),
        }

    enc_raw = _get_ci(s, "encryption", "default_encryption",
                      "server_side_encryption",
                      "ServerSideEncryptionConfiguration", default={}) or {}
    if isinstance(enc_raw, bool):
        enc_raw = {"enabled": enc_raw}
    rules = _get_ci(enc_raw, "rules", "Rules", default=[]) or []
    first_rule = rules[0] if rules and isinstance(rules[0], dict) else {}
    apply = _get_ci(first_rule, "ApplyServerSideEncryptionByDefault",
                    "apply_server_side_encryption_by_default", default={}) or {}
    enc_type = (_get_ci(enc_raw, "type", "sse_algorithm", "algorithm",
                        "SSEAlgorithm")
                or _get_ci(apply, "SSEAlgorithm", "sse_algorithm"))
    kms_key = (_get_ci(enc_raw, "kms_key_id", "kms_master_key_id",
                       "KMSMasterKeyID")
               or _get_ci(apply, "KMSMasterKeyID", "kms_master_key_id"))
    enc_enabled = _get_ci(enc_raw, "enabled", default=None)
    if enc_enabled is None:
        enc_enabled = bool(enc_type)
    encryption = {
        "enabled": _truthy(enc_enabled),
        "type": str(enc_type).strip() if enc_type else None,
        "kms_key_id": str(kms_key) if kms_key else None,
        "bucket_key_enabled": _truthy(_get_ci(
            enc_raw, "bucket_key_enabled", "BucketKeyEnabled",
            default=_get_ci(first_rule, "BucketKeyEnabled", default=False))),
    }

    ver_raw = _get_ci(s, "versioning", "VersioningConfiguration",
                      default={}) or {}
    if isinstance(ver_raw, bool):
        ver_raw = {"enabled": ver_raw}
    status = _get_ci(ver_raw, "status", "Status")
    ver_enabled = _get_ci(ver_raw, "enabled", default=None)
    if ver_enabled is None:
        ver_enabled = str(status).lower() == "enabled" if status else False
    mfa_raw = _get_ci(s, "mfa_delete", "MFADelete",
                      default=_get_ci(ver_raw, "mfa_delete", "MFADelete"))
    versioning = {
        "enabled": _truthy(ver_enabled),
        "suspended": str(status).lower() == "suspended" if status else False,
        "mfa_delete": _truthy(mfa_raw) if not isinstance(mfa_raw, str)
        else mfa_raw.strip().lower() == "enabled",
    }

    log_raw = _get_ci(s, "logging", "server_access_logging",
                      "LoggingEnabled", default={}) or {}
    if isinstance(log_raw, bool):
        log_raw = {"enabled": log_raw}
    target_bucket = _get_ci(log_raw, "target_bucket", "TargetBucket",
                            "destination_bucket")
    log_enabled = _get_ci(log_raw, "enabled", default=None)
    if log_enabled is None:
        log_enabled = bool(target_bucket)
    logging_cfg = {
        "enabled": _truthy(log_enabled),
        "target_bucket": str(target_bucket) if target_bucket else None,
        "target_prefix": _get_ci(log_raw, "target_prefix", "TargetPrefix",
                                 "prefix"),
    }

    life_raw = _get_ci(s, "lifecycle", "lifecycle_configuration",
                       "LifecycleConfiguration", default=None)
    lifecycle = {"enabled": False, "rules": [],
                 "abort_multipart_days": None,
                 "noncurrent_expiration_days": None}
    if isinstance(life_raw, bool):
        lifecycle["enabled"] = life_raw
    elif isinstance(life_raw, dict):
        life_rules = _get_ci(life_raw, "rules", "Rules", default=[]) or []
        lifecycle["rules"] = [r for r in life_rules if isinstance(r, dict)]
        enabled = _get_ci(life_raw, "enabled", default=None)
        lifecycle["enabled"] = (_truthy(enabled) if enabled is not None
                                else bool(lifecycle["rules"]))
        lifecycle["abort_multipart_days"] = _get_ci(
            life_raw, "abort_incomplete_multipart_upload_days",
            "abort_multipart_days")
        lifecycle["noncurrent_expiration_days"] = _get_ci(
            life_raw, "noncurrent_version_expiration_days",
            "noncurrent_expiration_days")
        for rule in lifecycle["rules"]:
            abort = _get_ci(rule, "AbortIncompleteMultipartUpload",
                            "abort_incomplete_multipart_upload", default={}) or {}
            if isinstance(abort, dict) and lifecycle["abort_multipart_days"] is None:
                lifecycle["abort_multipart_days"] = _get_ci(
                    abort, "DaysAfterInitiation", "days_after_initiation",
                    "days")
            noncur = _get_ci(rule, "NoncurrentVersionExpiration",
                             "noncurrent_version_expiration", default={}) or {}
            if isinstance(noncur, dict) and \
                    lifecycle["noncurrent_expiration_days"] is None:
                lifecycle["noncurrent_expiration_days"] = _get_ci(
                    noncur, "NoncurrentDays", "noncurrent_days", "days")

    acl_raw = _get_ci(s, "acl", "acl_grants", "grants", default=[]) or []
    acl_grants = []
    for grant in _as_list(acl_raw):
        if isinstance(grant, str):
            acl_grants.append(grant)
        elif isinstance(grant, dict):
            grantee = _get_ci(grant, "grantee", "Grantee", default={}) or {}
            uri = _get_ci(grantee, "uri", "URI") or _get_ci(grant, "uri", "URI")
            perm = _get_ci(grant, "permission", "Permission", default="")
            acl_grants.append(f"{uri or grantee} {perm}".strip())

    cors_raw = _get_ci(s, "cors", "cors_rules", "CORSRules", default=[]) or []
    cors_rules = []
    for rule in _as_list(cors_raw):
        if isinstance(rule, dict):
            cors_rules.append({
                "origins": [str(o) for o in _as_list(_get_ci(
                    rule, "allowed_origins", "AllowedOrigins", "origins",
                    default=[]))],
                "methods": [str(m).upper() for m in _as_list(_get_ci(
                    rule, "allowed_methods", "AllowedMethods", "methods",
                    default=[]))],
            })

    owner = _get_ci(s, "owner_account_id", "account_id", "owner_account",
                    "aws_account_id")
    return {
        "bucket_name": _get_ci(s, "bucket_name", "bucket", "name"),
        "owner_account_id": str(owner) if owner else None,
        "public_access_block": pab,
        "encryption": encryption,
        "versioning": versioning,
        "logging": logging_cfg,
        "lifecycle": lifecycle,
        "acl_grants": acl_grants,
        "cors_rules": cors_rules,
        "object_lock_enabled": _truthy(_get_ci(
            s, "object_lock_enabled", "object_lock", default=False)),
        "object_ownership": _get_ci(s, "object_ownership",
                                    "object_ownership_controls"),
        "website_hosting_enabled": _truthy(_get_ci(
            s, "website_hosting_enabled", "website_hosting",
            "static_website_hosting", default=False)),
        "_raw_keys": sorted(str(k) for k in s.keys()),
    }


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def _is_deny(statement):
    return str(_get_ci(statement, "effect", default="")).strip().lower() == "deny"


def _is_allow(statement):
    return str(_get_ci(statement, "effect", default="")).strip().lower() == "allow"


def _secure_transport_deny(statements):
    for st in statements:
        if not _is_deny(st):
            continue
        cond = condition_map(st)
        vals = [v.lower() for v in cond.get("aws:securetransport", [])]
        if "false" in vals:
            return True
    return False


def _encryption_deny(statements):
    for st in statements:
        if not _is_deny(st):
            continue
        if condition_map(st).keys() & ENCRYPTION_CONDITION_KEYS:
            return True
    return False


def _check_statement(st, index, settings, findings):
    label = statement_label(st, index)
    effect = str(_get_ci(st, "effect", default="") or "").strip()
    actions = actions_of(st)
    not_actions = not_actions_of(st)
    resources = resources_of(st)
    principals = principal_values(st)
    public = is_public_principal(st)
    cond = condition_map(st)
    cond_keys = {k for k in cond if not k.startswith("__op__")}
    owner = settings.get("owner_account_id") if settings else None
    enc = settings.get("encryption", {}) if settings else {}

    def add(rule, severity, points, title, detail, evidence, fix):
        findings.append(_finding(rule, severity, points, title, detail,
                                 evidence, fix, label))

    if effect.lower() not in ("allow", "deny"):
        add("invalid-effect", "medium", 8, "Statement has no valid Effect",
            "Every statement needs Effect Allow or Deny; anything else is "
            "ignored or rejected by AWS, so the intended rule may not apply.",
            f"Effect={effect!r}",
            "Set Effect to Allow or Deny.")
        return
    if not actions and not not_actions:
        add("missing-action", "medium", 8, "Statement has no Action",
            "A statement without Action/NotAction grants and denies nothing "
            "and usually means the policy was edited by mistake.",
            "Action missing", "Add the exact s3: actions intended.")
    if not resources and _get_ci(st, "notresource") is None:
        add("missing-resource", "medium", 8, "Statement has no Resource",
            "Bucket policies need a Resource ARN; without one the statement "
            "is invalid or does not protect what you think it does.",
            "Resource missing",
            "Add the bucket ARN and/or bucket/* object ARN.")
    if _get_ci(st, "notresource") is not None and _is_allow(st):
        add("notresource-allow", "high", 15, "Allow uses NotResource",
            "Allow + NotResource grants access to everything except the "
            "listed resources — almost always far broader than intended.",
            f"NotResource={_get_ci(st, 'notresource')}",
            "Replace NotResource with the exact Resource ARNs allowed.")
    if _get_ci(st, "notprincipal") is not None and _is_allow(st):
        add("notprincipal-allow", "critical", 25, "Allow uses NotPrincipal",
            "Allow + NotPrincipal grants access to everyone except the "
            "listed principals, including anonymous internet users.",
            f"NotPrincipal={_get_ci(st, 'notprincipal')}",
            "Replace NotPrincipal with the exact Principal ARNs allowed.")
    if not_actions and _is_allow(st):
        add("notaction-allow", "critical", 25, "Allow uses NotAction",
            "Allow + NotAction grants every S3 action except the listed "
            "ones, including future and destructive actions.",
            f"NotAction={', '.join(not_actions)}",
            "Replace NotAction with an explicit list of allowed actions.")

    if _is_deny(st):
        # Deny statements are usually protective; only flag weak scoping.
        if public and not cond_keys and grants(st, SENSITIVE_ACTIONS):
            add("unconditioned-public-deny", "low", 4,
                "Unconditioned Deny for everyone",
                "A Deny for Principal * with no condition can lock out "
                "legitimate users and break recovery; check it is intended.",
                f"Action={', '.join(actions)}",
                "Scope the Deny with a Condition (e.g. aws:SecureTransport "
                "false) or named principals.")
        return

    # ---- Allow statements from here ----
    if not principals and _get_ci(st, "notprincipal") is None:
        add("missing-principal", "medium", 8, "Allow has no Principal",
            "A bucket-policy Allow needs a Principal; without one it is "
            "invalid and grants nothing (or is not what you intended).",
            "Principal missing",
            "Add the exact principal ARN(s), never '*'.")
    if has_wildcard_action(st):
        add("wildcard-action", "critical" if public else "high",
            25 if public else 15, "Wildcard action s3:* allowed",
            "s3:* grants every S3 action, including deleting objects and "
            "rewriting the bucket policy itself.",
            f"Action={', '.join(actions)}",
            "List only the actions needed, e.g. s3:GetObject.")
    elif has_partial_wildcard_action(st):
        add("partial-wildcard-action", "medium", 8,
            "Wildcard pattern in Action",
            "Patterns like s3:Get* or s3:Delete* also match actions you "
            "may not have meant to grant, including future ones.",
            f"Action={', '.join(actions)}",
            "Replace wildcard patterns with explicit action names.")
    for res in resources:
        low = res.strip().lower()
        if low in ("*", "arn:aws:s3:::*", "arn:aws:s3:::*/*"):
            add("wildcard-resource", "high", 15, "Wildcard Resource",
                "Resource '*' covers every bucket and object the principal "
                "can reach, not just this bucket.",
                f"Resource={res}",
                "Use this bucket's ARN and specific prefixes, e.g. "
                "arn:aws:s3:::my-bucket/reports/*.")
        elif re.fullmatch(r"arn:aws:s3:::[^/]+/\*", low) and public:
            add("public-all-objects-resource", "medium", 8,
                "Public access to every object (bucket/*)",
                "bucket/* exposes every current and future object, "
                "including files uploaded later by mistake.",
                f"Resource={res}",
                "Limit public access to one prefix, e.g. bucket/public/*, "
                "or remove public access entirely.")

    if public:
        org_scoped = bool(cond_keys & ORG_CONDITION_KEYS)
        if grants(st, ADMIN_ACTIONS):
            add("public-admin", "critical", 25,
                "Public principal can administer the bucket",
                "Principal '*' with bucket-admin actions lets anyone on the "
                "internet change the policy/ACL or delete the bucket.",
                f"Principal=* Action={', '.join(actions)}",
                "Remove '*' and grant admin actions only to your own roles.")
        if grants(st, DELETE_ACTIONS):
            add("public-delete", "critical", 25,
                "Anyone on the internet can delete objects",
                "Principal '*' with delete actions lets anonymous users "
                "destroy your data.",
                f"Principal=* Action={', '.join(actions)}",
                "Remove public delete; only your own roles should delete.")
        if grants(st, WRITE_ACTIONS):
            add("public-write", "critical", 25,
                "Anyone on the internet can write objects",
                "Principal '*' with write actions lets anonymous users "
                "upload/replace files (storage abuse, malware hosting).",
                f"Principal=* Action={', '.join(actions)}",
                "Remove public write; only your own roles should upload.")
        if grants(st, READ_ACTIONS):
            add("public-read", "high", 15,
                "Anyone on the internet can read objects",
                "Principal '*' with GetObject makes objects world-readable; "
                "a single mistaken upload becomes a data leak.",
                f"Principal=* Action={', '.join(actions)}",
                "Remove public read, or limit it to a dedicated public/ "
                "prefix with Block Public Access reviewed.")
        if grants(st, LIST_ACTIONS):
            add("public-list", "high", 15,
                "Anyone on the internet can list the bucket",
                "Anonymous ListBucket reveals every object name, which "
                "helps attackers find sensitive files.",
                f"Principal=* Action={', '.join(actions)}",
                "Remove public s3:ListBucket.")
        if not (grants(st, ADMIN_ACTIONS | DELETE_ACTIONS | WRITE_ACTIONS
                       | READ_ACTIONS | LIST_ACTIONS)):
            add("public-principal", "medium", 8, "Public principal '*'",
                "Principal '*' means anyone, including anonymous users, "
                "unless a strong Condition narrows it.",
                f"Principal=* Action={', '.join(actions)}",
                "Replace '*' with your account/role ARNs.")
        if not org_scoped:
            add("public-no-org-condition", "medium", 8,
                "Public statement has no organisation condition",
                "Without aws:PrincipalOrgID / aws:SourceOrg, a '*' (or "
                "broad) grant is not limited to your AWS Organization.",
                "No aws:PrincipalOrgID/aws:SourceOrg condition",
                "Add a Condition aws:PrincipalOrgID = your org id, or "
                "name exact principals instead of '*'.")

    # Cross-account principals
    accounts = {account_of(p) for p in principals}
    accounts.discard(None)
    if owner and accounts - {owner}:
        external = sorted(accounts - {owner})
        if not (cond_keys & SCOPING_CONDITION_KEYS):
            add("cross-account-no-condition", "high", 15,
                "Cross-account access without a scoping condition",
                "Another AWS account is granted access with no "
                "aws:SourceOrg, aws:PrincipalOrgID, aws:ExternalId or "
                "aws:SourceArn condition to prevent confused-deputy abuse.",
                f"External account(s): {', '.join(external)}",
                "Add aws:PrincipalOrgID / aws:SourceOrg, or an "
                "aws:ExternalId / aws:SourceArn condition agreed with "
                "that account.")
        elif "aws:externalid" not in cond_keys and \
                not (cond_keys & ORG_CONDITION_KEYS):
            add("cross-account-no-external-id", "low", 4,
                "Cross-account access without ExternalId/org condition",
                "The grant is scoped, but neither an ExternalId nor an "
                "organisation condition is present.",
                f"External account(s): {', '.join(external)}",
                "Prefer aws:PrincipalOrgID, or add an aws:ExternalId.")

    # Sensitive actions to named principals with no condition at all
    if not public and grants(st, SENSITIVE_ACTIONS) and not cond_keys:
        add("sensitive-action-no-condition", "medium", 8,
            "Sensitive actions granted with no condition",
            "Delete/admin actions with no Condition rely only on the "
            "principal's credentials; a leaked key has full power.",
            f"Action={', '.join(actions)}",
            "Add conditions such as aws:PrincipalOrgID, aws:SourceVpce "
            "or MFA (aws:MultiFactorAuthPresent).")

    # Condition weaknesses
    for key in ("aws:sourceip", "aws:principalip"):
        for val in cond.get(key, []):
            if val.strip() in ("0.0.0.0/0", "::/0", "*"):
                add("condition-any-ip", "high", 15,
                    "Condition allows any IP address",
                    f"{key} = {val} matches the whole internet, so the "
                    "condition adds no protection.",
                    f"{key}={val}",
                    "Restrict to your office/VPN CIDR ranges.")
            else:
                m = re.search(r"/(\d{1,3})$", val.strip())
                if m and int(m.group(1)) <= 8:
                    add("condition-broad-ip", "medium", 8,
                        "Condition allows a very broad IP range",
                        f"{key} = {val} covers millions of addresses.",
                        f"{key}={val}",
                        "Narrow the CIDR to the networks that really need "
                        "access.")
    secure_vals = [v.lower() for v in cond.get("aws:securetransport", [])]
    if "false" in secure_vals:
        add("allow-insecure-transport", "high", 15,
            "Allow explicitly permits plain HTTP",
            "aws:SecureTransport=false in an Allow permits unencrypted "
            "HTTP, exposing data and credentials in transit.",
            "aws:SecureTransport=false",
            "Require HTTPS: deny when aws:SecureTransport is false.")
    if cond_keys and cond_keys <= {"aws:referer"}:
        add("referer-only-condition", "low", 4,
            "Only a Referer condition protects this grant",
            "aws:Referer is set by the client and is trivial to spoof; "
            "it is not authentication.",
            f"Condition keys: {', '.join(sorted(cond_keys))}",
            "Use real principals/org conditions; keep Referer only as "
            "an extra layer.")
    if cond_keys and cond_keys <= {"aws:useragent"}:
        add("useragent-only-condition", "low", 4,
            "Only a UserAgent condition protects this grant",
            "aws:UserAgent is client-controlled and trivial to spoof.",
            f"Condition keys: {', '.join(sorted(cond_keys))}",
            "Use real principals/org conditions instead.")
    for val in cond.get("s3:prefix", []):
        if val.strip() in ("*", ""):
            add("wildcard-prefix-condition", "low", 4,
                "s3:prefix condition allows every prefix",
                "A wildcard prefix lets the principal list the whole "
                "bucket instead of one folder.",
                f"s3:prefix={val!r}",
                "Limit s3:prefix to the exact prefixes needed.")
    if not cond_keys and not public and \
            grants(st, READ_ACTIONS | LIST_ACTIONS | WRITE_ACTIONS):
        add("allow-no-condition", "low", 4,
            "Allow statement has no condition",
            "No Condition means the grant applies from any network and "
            "any context the principal can authenticate from.",
            f"Principal={', '.join(principals)} Action={', '.join(actions)}",
            "Consider aws:PrincipalOrgID, aws:SourceVpce or "
            "aws:SecureTransport conditions.")

    # Encryption on upload
    if grants(st, WRITE_ACTIONS) and \
            not (cond_keys & ENCRYPTION_CONDITION_KEYS) and \
            not enc.get("enabled"):
        add("putobject-no-encryption-condition", "medium", 8,
            "Uploads allowed without an encryption condition",
            "PutObject is allowed with no "
            "s3:x-amz-server-side-encryption condition and no default "
            "bucket encryption in the settings, so objects may be stored "
            "unencrypted or with the wrong key.",
            f"Action={', '.join(actions)}",
            "Enable default encryption (SSE-KMS) and/or deny PutObject "
            "when the encryption header is missing/wrong.")
    if grants(st, WRITE_ACTIONS) and enc.get("type") == "aws:kms" and \
            "s3:x-amz-server-side-encryption-aws-kms-key-id" not in cond_keys \
            and not enc.get("kms_key_id"):
        add("kms-no-key-condition", "low", 4,
            "SSE-KMS without a pinned KMS key",
            "Encryption type is aws:kms but no key id is pinned in the "
            "settings or the policy condition.",
            "aws:kms with no KMS key id",
            "Pin the customer-managed KMS key id in default encryption "
            "and in the policy condition.")


def _check_settings(settings, findings):
    def add(rule, severity, points, title, detail, evidence, fix):
        findings.append(_finding(rule, severity, points, title, detail,
                                 evidence, fix, "Bucket settings"))

    if settings is None:
        add("settings-not-provided", "low", 4,
            "Bucket settings not provided",
            "Public Access Block, encryption, versioning, logging and "
            "MFA delete could not be verified from the policy alone.",
            "No settings JSON supplied",
            "Re-run with the bucket settings JSON (public access block, "
            "encryption, versioning, logging, lifecycle) for a full audit.")
        return

    pab = settings["public_access_block"]
    pab_labels = {
        "block_public_policy": ("high", 15, "BlockPublicPolicy is off",
                                "New public bucket policies are not blocked."),
        "restrict_public_buckets": ("high", 15, "RestrictPublicBuckets is off",
                                    "Existing public policies are not "
                                    "restricted to your account/org."),
        "block_public_acls": ("medium", 8, "BlockPublicAcls is off",
                              "New public ACLs are not blocked."),
        "ignore_public_acls": ("medium", 8, "IgnorePublicAcls is off",
                               "Existing public ACLs are still honoured."),
    }
    for key, (severity, points, title, detail) in pab_labels.items():
        if not pab.get(key):
            add(f"pab-{key.replace('_', '-')}", severity, points,
                f"Public Access Block: {title}",
                detail + " Block Public Access is the safety net that "
                "keeps a mistaken policy/ACL from exposing the bucket.",
                f"{key}=false",
                "Turn on all four Block Public Access settings for the "
                "bucket (and the account).")

    enc = settings["encryption"]
    if not enc["enabled"]:
        add("encryption-disabled", "high", 15,
            "Default bucket encryption is off",
            "Objects uploaded without an encryption header are stored "
            "without server-side encryption.",
            "encryption.enabled=false",
            "Enable default encryption, preferably SSE-KMS with a "
            "customer-managed key.")
    elif (enc["type"] or "").upper() == "AES256":
        add("encryption-sse-s3", "low", 4,
            "Default encryption is SSE-S3 (AES256), not SSE-KMS",
            "SSE-S3 works, but SSE-KMS gives key policies, rotation and "
            "CloudTrail visibility of key use.",
            "encryption.type=AES256",
            "Consider SSE-KMS with a customer-managed key for sensitive "
            "buckets.")
    elif (enc["type"] or "").lower() == "aws:kms" and not enc["kms_key_id"]:
        add("encryption-kms-no-key", "medium", 8,
            "SSE-KMS enabled but no KMS key id recorded",
            "Without a pinned customer-managed key you may be using the "
            "AWS-managed key with no key-policy control.",
            "encryption.type=aws:kms, kms_key_id missing",
            "Pin a customer-managed KMS key id.")
    if enc["enabled"] and (enc["type"] or "").lower() == "aws:kms" and \
            not enc["bucket_key_enabled"]:
        add("bucket-key-disabled", "low", 4, "S3 Bucket Key is off",
            "Bucket Key reduces KMS request cost and throttling for "
            "SSE-KMS buckets.",
            "bucket_key_enabled=false",
            "Enable S3 Bucket Key unless you need per-object key audit.")

    ver = settings["versioning"]
    if not ver["enabled"]:
        add("versioning-disabled", "medium", 8,
            "Versioning is " + ("suspended" if ver["suspended"] else "off"),
            "Without versioning, an overwrite or delete (accidental or "
            "ransomware) destroys the only copy.",
            f"versioning.enabled=false suspended={ver['suspended']}",
            "Enable versioning on the bucket.")
    elif not ver["mfa_delete"]:
        add("mfa-delete-disabled", "medium", 8, "MFA Delete is off",
            "Versioning is on, but versions can be permanently deleted "
            "with stolen credentials alone — no MFA required.",
            "mfa_delete=false",
            "Enable MFA Delete (root user, via CLI) for important buckets.")

    log = settings["logging"]
    if not log["enabled"]:
        add("logging-disabled", "medium", 8,
            "Server access logging is off",
            "Without access logs you cannot see who read/wrote objects "
            "or investigate an incident.",
            "logging.enabled=false",
            "Enable server access logging to a separate log bucket "
            "(and CloudTrail data events for sensitive buckets).")
    else:
        if settings.get("bucket_name") and log["target_bucket"] and \
                log["target_bucket"] == settings["bucket_name"]:
            add("logging-same-bucket", "low", 4,
                "Access logs are delivered to the same bucket",
                "Logging a bucket into itself can create log loops and "
                "mixes logs with data.",
                f"target_bucket={log['target_bucket']}",
                "Use a separate, locked-down log bucket.")
        if not log["target_prefix"]:
            add("logging-no-prefix", "low", 4,
                "Access logging has no target prefix",
                "Logs without a prefix are harder to lifecycle and audit.",
                "target_prefix missing",
                "Set a target prefix such as logs/<bucket>/.")

    life = settings["lifecycle"]
    if not life["enabled"]:
        add("lifecycle-missing", "low", 4, "No lifecycle configuration",
            "Without lifecycle rules, incomplete multipart uploads and "
            "old versions accumulate cost forever.",
            "lifecycle.enabled=false",
            "Add lifecycle rules: abort incomplete multipart uploads, "
            "expire noncurrent versions, transition cold data.")
    else:
        if life["abort_multipart_days"] is None:
            add("lifecycle-no-abort-multipart", "low", 4,
                "Lifecycle does not abort incomplete multipart uploads",
                "Abandoned multipart parts are billed until removed.",
                "abort_multipart_days missing",
                "Abort incomplete multipart uploads after e.g. 7 days.")
        if ver["enabled"] and life["noncurrent_expiration_days"] is None:
            add("lifecycle-no-noncurrent-expiration", "low", 4,
                "Lifecycle never expires noncurrent versions",
                "With versioning on and no noncurrent expiration, storage "
                "grows without bound.",
                "noncurrent_expiration_days missing",
                "Expire noncurrent versions after a retention window "
                "that fits your recovery needs.")

    for grant in settings["acl_grants"]:
        low = grant.lower()
        if "allusers" in low:
            write = any(w in low for w in ("write", "full_control"))
            add("acl-public-allusers", "critical" if write else "high",
                25 if write else 15,
                "Bucket ACL grants access to AllUsers (the public)",
                "The AllUsers group is everyone on the internet, "
                "including anonymous users.",
                f"ACL grant: {grant}",
                "Remove the AllUsers ACL grant and enable Block Public "
                "Access + BucketOwnerEnforced.")
        elif "authenticatedusers" in low:
            add("acl-authenticated-users", "high", 15,
                "Bucket ACL grants access to AuthenticatedUsers",
                "AuthenticatedUsers is any AWS account in the world, "
                "not just yours.",
                f"ACL grant: {grant}",
                "Remove the AuthenticatedUsers ACL grant.")

    ownership = (settings.get("object_ownership") or "")
    if ownership and ownership.lower() != "bucketownerenforced":
        add("object-ownership-not-enforced", "low", 4,
            "Object Ownership is not BucketOwnerEnforced",
            "ACLs are still enabled, which is a common source of "
            "accidental public access.",
            f"object_ownership={ownership}",
            "Set Object Ownership to BucketOwnerEnforced (ACLs disabled).")

    for rule in settings["cors_rules"]:
        if "*" in rule["origins"]:
            dangerous = bool(set(rule["methods"]) & {"PUT", "POST", "DELETE"})
            add("cors-wildcard-origin", "medium" if dangerous else "low",
                8 if dangerous else 4,
                "CORS allows any origin (*)",
                "Any website can make browsers call this bucket"
                + (" with write/delete methods." if dangerous else "."),
                f"origins=* methods={', '.join(rule['methods'])}",
                "List only your own site origins in the CORS rule.")

    if settings["website_hosting_enabled"]:
        add("website-hosting-enabled", "medium", 8,
            "Static website hosting is enabled",
            "Website hosting expects public reads; make sure this bucket "
            "holds only intentionally public content, nothing else.",
            "website_hosting_enabled=true",
            "Use a dedicated public bucket (or CloudFront + OAC with a "
            "private bucket) and keep private data elsewhere.")

    if not settings["object_lock_enabled"]:
        add("object-lock-disabled", "low", 4, "Object Lock is off",
            "Object Lock (WORM retention) protects against ransomware "
            "and accidental permanent deletion for critical buckets.",
            "object_lock_enabled=false",
            "Consider Object Lock with a retention period for backups/"
            "compliance buckets (must be enabled at bucket creation).")


def audit_policy(policy, settings=None, name="My S3 bucket"):
    """Audit a parsed policy dict (+ optional settings dict)."""
    policy = parse_policy(policy)
    settings = parse_settings(settings)
    statements = statements_of(policy)
    findings = []

    def add(rule, severity, points, title, detail, evidence, fix,
            resource="Bucket policy"):
        findings.append(_finding(rule, severity, points, title, detail,
                                 evidence, fix, resource))

    version = _get_ci(policy, "version")
    if not version:
        add("missing-version", "low", 4, "Policy has no Version field",
            "Without \"Version\": \"2012-10-17\", newer policy features "
            "(variables, some condition keys) behave differently.",
            "Version missing",
            "Add \"Version\": \"2012-10-17\" at the top of the policy.")
    elif str(version) != "2012-10-17":
        add("old-version", "low", 4, f"Policy Version is {version}",
            "The current policy language version is 2012-10-17; older "
            "versions lack features and can surprise you.",
            f"Version={version}",
            "Change Version to 2012-10-17 and re-test the policy.")
    if not statements:
        add("no-statements", "medium", 8, "Policy has no statements",
            "An empty Statement list grants nothing and denies nothing; "
            "access then depends only on IAM/ACLs.",
            "Statement=[]",
            "Add explicit Allow statements for your roles and protective "
            "Deny statements (HTTPS-only, encryption).")

    sids = [_get_ci(st, "sid") for st in statements]
    if statements and any(not sid for sid in sids):
        add("missing-sid", "low", 4, "Some statements have no Sid",
            "Sids make policies readable and findings/logs traceable to "
            "a named statement.",
            f"{sum(1 for s in sids if not s)} of {len(sids)} statements "
            "have no Sid",
            "Give every statement a short descriptive Sid.")
    seen, dupes = set(), set()
    for sid in sids:
        if sid and sid in seen:
            dupes.add(sid)
        seen.add(sid)
    if dupes:
        add("duplicate-sid", "low", 4, "Duplicate Sid values",
            "Duplicate Sids confuse readers and tooling that references "
            "statements by Sid.",
            f"Duplicated: {', '.join(sorted(str(d) for d in dupes))}",
            "Make every Sid unique.")

    for index, st in enumerate(statements):
        _check_statement(st, index, settings, findings)

    secure_deny = _secure_transport_deny(statements)
    if statements and not secure_deny:
        add("no-secure-transport-deny", "medium", 8,
            "No HTTPS-only (aws:SecureTransport) deny",
            "Nothing in the policy denies plain-HTTP requests, so data "
            "can travel unencrypted if a client allows it.",
            "No Deny with aws:SecureTransport=false",
            "Add a Deny statement: Principal *, Action s3:*, Resource "
            "bucket + bucket/*, Condition Bool aws:SecureTransport=false.")
    enc_deny = _encryption_deny(statements)
    if statements and not enc_deny and \
            any(_is_allow(st) and grants(st, WRITE_ACTIONS)
                for st in statements):
        add("no-encryption-deny", "low", 4,
            "No deny for uploads with wrong/missing encryption",
            "Default encryption helps, but an explicit Deny on PutObject "
            "with the wrong s3:x-amz-server-side-encryption header "
            "guarantees the intended encryption.",
            "No Deny with an encryption condition key",
            "Deny s3:PutObject when "
            "s3:x-amz-server-side-encryption is not aws:kms (or your "
            "chosen type/key).")

    _check_settings(settings, findings)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], -f["points"], f["id"]))
    score = max(0, 100 - sum(f["points"] for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    pab = settings["public_access_block"] if settings else {}
    config = {
        "statements": len(statements),
        "allow_statements": sum(1 for s in statements if _is_allow(s)),
        "deny_statements": sum(1 for s in statements if _is_deny(s)),
        "public_statements": sum(1 for s in statements
                                 if _is_allow(s) and is_public_principal(s)),
        "wildcard_action_statements": sum(
            1 for s in statements if _is_allow(s) and has_wildcard_action(s)),
        "secure_transport_deny": secure_deny,
        "encryption_deny": enc_deny,
        "settings_provided": settings is not None,
        "public_access_block_complete": bool(pab) and all(pab.values()),
        "encryption_enabled": bool(settings and
                                   settings["encryption"]["enabled"]),
        "encryption_type": settings["encryption"]["type"] if settings else None,
        "versioning_enabled": bool(settings and
                                   settings["versioning"]["enabled"]),
        "mfa_delete": bool(settings and settings["versioning"]["mfa_delete"]),
        "logging_enabled": bool(settings and settings["logging"]["enabled"]),
        "lifecycle_enabled": bool(settings and
                                  settings["lifecycle"]["enabled"]),
        "bucket_name": settings.get("bucket_name") if settings else None,
    }
    return {"name": name, "score": score, "grade": grade_for(score),
            "findings": findings, "counts": counts, "config": config}


# Backwards-friendly aliases
audit_bucket = audit_policy


def audit_text(policy_text, name="My S3 bucket", settings_text=None):
    """Audit bucket-policy JSON text (+ optional settings JSON text)."""
    policy = parse_policy(policy_text)
    settings = parse_settings(settings_text) if settings_text else None
    return audit_policy(policy, settings=settings, name=name)
