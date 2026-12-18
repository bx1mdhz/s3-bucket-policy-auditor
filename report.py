"""Markdown report export."""


def to_markdown(audit):
    lines = [f"# S3 Bucket Policy Audit — {audit.get('name', '')}", "",
             f"**Score:** {audit.get('score')}/100  "
             f"**Grade:** {audit.get('grade')}", "",
             "> Offline analysis of a pasted bucket policy (and optional "
             "settings) only. Only audit buckets you own or have written "
             "permission to test. This tool never calls AWS or any "
             "network service.", "",
             "## Bucket summary", ""]
    cfg = audit.get("config") or {}
    for k in ("bucket_name", "statements", "allow_statements",
              "deny_statements", "public_statements",
              "wildcard_action_statements", "secure_transport_deny",
              "encryption_deny", "settings_provided",
              "public_access_block_complete", "encryption_enabled",
              "encryption_type", "versioning_enabled", "mfa_delete",
              "logging_enabled", "lifecycle_enabled"):
        if k in cfg:
            lines.append(f"- **{k}:** `{cfg[k]}`")
    lines += ["", "## Findings", ""]
    if not audit.get("findings"):
        lines.append("No findings. This bucket looks good.")
    for f in audit.get("findings", []):
        lines += [f"### [{f['severity'].upper()}] {f['title']}", "",
                  f["detail"], "",
                  f"**Statement:** `{f.get('resource', '')}`", "",
                  f"**Evidence:** `{f.get('evidence', '')}`", "",
                  f"**Fix:** {f['fix']}", ""]
    lines += ["---", "", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
