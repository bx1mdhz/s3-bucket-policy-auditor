import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cli
import db as dbmod
from app import create_app
from checker import (account_of, audit_policy, audit_text, grade_for,
                     parse_policy, parse_settings)
from demo_data import DEMO_BUCKETS, GOOD_POLICY, GOOD_SETTINGS, run_demo
from report import to_markdown

OWNER = "111122223333"
ROLE = f"arn:aws:iam::{OWNER}:role/app-server"
BUCKET = "arn:aws:s3:::my-bucket"
OBJECTS = "arn:aws:s3:::my-bucket/*"


def ids(result):
    return [f["id"] for f in result["findings"]]


def policy(*statements, version="2012-10-17"):
    doc = {"Statement": list(statements)}
    if version is not None:
        doc["Version"] = version
    return doc


def allow(**kw):
    st = {"Sid": "S1", "Effect": "Allow", "Principal": {"AWS": ROLE},
          "Action": "s3:GetObject", "Resource": OBJECTS,
          "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-org1"}}}
    st.update(kw)
    return st


def good_settings(**overrides):
    settings = copy.deepcopy(GOOD_SETTINGS)
    settings.update(overrides)
    return settings


def audit(statements, settings=None):
    if settings is None:
        settings = good_settings()
    return audit_policy(policy(*statements), settings=settings)


# ---------------------------------------------------------------- demos

@pytest.mark.parametrize("key,score,grade", [("good", 100, "A"),
                                             ("mixed", 58, "D"),
                                             ("bad", 0, "F")])
def test_demo_scores(key, score, grade):
    result = run_demo(key)
    assert result["score"] == score
    assert result["grade"] == grade
    assert result["demo_key"] == key


def test_demo_keys():
    assert sorted(DEMO_BUCKETS) == ["bad", "good", "mixed"]


def test_unknown_demo_is_none():
    assert run_demo("nope") is None


def test_good_demo_has_no_findings():
    assert run_demo("good")["findings"] == []


def test_bad_demo_has_critical_findings():
    result = run_demo("bad")
    assert result["counts"]["critical"] >= 5
    assert "public-delete" in ids(result)
    assert "wildcard-action" in ids(result)


def test_mixed_demo_findings():
    result = run_demo("mixed")
    assert "public-read" in ids(result)
    assert "pab-block-public-policy" in ids(result)


# ---------------------------------------------------------------- grades

@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89, "B"),
                                         (75, "B"), (74, "C"), (60, "C"),
                                         (59, "D"), (40, "D"), (39, "F"),
                                         (0, "F")])
def test_grade_for(score, grade):
    assert grade_for(score) == grade


# ---------------------------------------------------------------- parsing

def test_parse_policy_json_string():
    assert parse_policy('{"Version": "2012-10-17", "Statement": []}')[
        "Version"] == "2012-10-17"


def test_parse_policy_wrapper():
    assert parse_policy({"Policy": GOOD_POLICY}) == GOOD_POLICY


def test_parse_policy_wrapper_json_string():
    wrapped = {"policy": json.dumps(GOOD_POLICY)}
    assert parse_policy(wrapped)["Version"] == "2012-10-17"


@pytest.mark.parametrize("bad", ["", "not json", "[1,2]", "42"])
def test_parse_policy_rejects(bad):
    with pytest.raises(ValueError):
        parse_policy(bad)


def test_single_statement_dict():
    result = audit_policy({"Version": "2012-10-17", "Statement": allow()},
                          settings=good_settings())
    assert result["config"]["statements"] == 1


def test_parse_settings_none_and_empty():
    assert parse_settings(None) is None
    assert parse_settings("") is None
    assert parse_settings({}) is None


def test_parse_settings_bad_json():
    with pytest.raises(ValueError):
        parse_settings("{oops")


def test_parse_settings_aws_cli_shapes():
    settings = parse_settings({
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "ServerSideEncryptionConfiguration": {"Rules": [{
            "ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "key-1"},
            "BucketKeyEnabled": True}]},
        "VersioningConfiguration": {"Status": "Enabled",
                                    "MFADelete": "Enabled"},
        "LoggingEnabled": {"TargetBucket": "logs", "TargetPrefix": "x/"},
        "LifecycleConfiguration": {"Rules": [{
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
            "NoncurrentVersionExpiration": {"NoncurrentDays": 30}}]},
    })
    assert all(settings["public_access_block"].values())
    assert settings["encryption"]["type"] == "aws:kms"
    assert settings["encryption"]["kms_key_id"] == "key-1"
    assert settings["encryption"]["bucket_key_enabled"] is True
    assert settings["versioning"] == {"enabled": True, "suspended": False,
                                      "mfa_delete": True}
    assert settings["logging"]["target_bucket"] == "logs"
    assert settings["lifecycle"]["abort_multipart_days"] == 7
    assert settings["lifecycle"]["noncurrent_expiration_days"] == 30


@pytest.mark.parametrize("value,expected", [
    (ROLE, OWNER), (OWNER, OWNER), ("*", None),
    ("arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess", None),
    ("o-exampleorg1", None)])
def test_account_of(value, expected):
    assert account_of(value) == expected


# ------------------------------------------------------- public principal

@pytest.mark.parametrize("action,finding", [
    ("s3:GetObject", "public-read"),
    ("s3:PutObject", "public-write"),
    ("s3:DeleteObject", "public-delete"),
    ("s3:ListBucket", "public-list"),
    ("s3:PutBucketPolicy", "public-admin"),
    ("s3:GetBucketLocation", "public-principal"),
])
def test_public_principal_actions(action, finding):
    st = allow(Principal="*", Action=action)
    assert finding in ids(audit([st]))


def test_public_principal_aws_star():
    st = allow(Principal={"AWS": "*"}, Action="s3:GetObject")
    assert "public-read" in ids(audit([st]))


def test_public_no_org_condition():
    st = allow(Principal="*", Action="s3:GetObject", Condition={})
    assert "public-no-org-condition" in ids(audit([st]))


def test_public_with_org_condition_no_org_finding():
    st = allow(Principal="*", Action="s3:GetObject")
    assert "public-no-org-condition" not in ids(audit([st]))


def test_public_all_objects_resource():
    st = allow(Principal="*", Action="s3:GetObject", Resource=OBJECTS)
    assert "public-all-objects-resource" in ids(audit([st]))


def test_public_narrow_prefix_no_all_objects_finding():
    st = allow(Principal="*", Action="s3:GetObject",
               Resource="arn:aws:s3:::my-bucket/public/*")
    assert "public-all-objects-resource" not in ids(audit([st]))


# ------------------------------------------------------------- wildcards

@pytest.mark.parametrize("action", ["s3:*", "*", "S3:*"])
def test_wildcard_action(action):
    assert "wildcard-action" in ids(audit([allow(Action=action)]))


@pytest.mark.parametrize("action", ["s3:Get*", "s3:Delete*", "s3:*Object"])
def test_partial_wildcard_action(action):
    assert "partial-wildcard-action" in ids(audit([allow(Action=action)]))


@pytest.mark.parametrize("resource", ["*", "arn:aws:s3:::*", "arn:aws:s3:::*/*"])
def test_wildcard_resource(resource):
    assert "wildcard-resource" in ids(audit([allow(Resource=resource)]))


def test_wildcard_action_grants_delete_when_public():
    st = allow(Principal="*", Action="s3:*")
    result = audit([st])
    assert "public-delete" in ids(result)
    assert "public-admin" in ids(result)


# -------------------------------------------------------- Not* elements

def test_notprincipal_allow():
    st = allow()
    del st["Principal"]
    st["NotPrincipal"] = {"AWS": ROLE}
    assert "notprincipal-allow" in ids(audit([st]))


def test_notaction_allow():
    st = allow()
    del st["Action"]
    st["NotAction"] = "s3:GetObject"
    assert "notaction-allow" in ids(audit([st]))


def test_notresource_allow():
    st = allow()
    del st["Resource"]
    st["NotResource"] = OBJECTS
    assert "notresource-allow" in ids(audit([st]))


def test_notprincipal_in_deny_is_fine():
    st = {"Sid": "D1", "Effect": "Deny",
          "NotPrincipal": {"AWS": ROLE}, "Action": "s3:*",
          "Resource": [BUCKET, OBJECTS],
          "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": "o-org1"}}}
    result = audit([allow(), st])
    assert "notprincipal-allow" not in ids(result)


# ------------------------------------------------------------ cross-account

def test_cross_account_no_condition():
    st = allow(Principal={"AWS": "arn:aws:iam::999988887777:root"},
               Condition={})
    assert "cross-account-no-condition" in ids(audit([st]))


def test_cross_account_source_account_only():
    st = allow(Principal={"AWS": "999988887777"},
               Condition={"StringEquals": {"aws:SourceAccount": "999988887777"}})
    result = audit([st])
    assert "cross-account-no-external-id" in ids(result)
    assert "cross-account-no-condition" not in ids(result)


def test_cross_account_with_org_condition_ok():
    st = allow(Principal={"AWS": "arn:aws:iam::999988887777:root"})
    result = audit([st])
    assert "cross-account-no-condition" not in ids(result)
    assert "cross-account-no-external-id" not in ids(result)


def test_cross_account_with_external_id_ok():
    st = allow(Principal={"AWS": "arn:aws:iam::999988887777:root"},
               Condition={"StringEquals": {"aws:ExternalId": "secret-id"}})
    result = audit([st])
    assert "cross-account-no-condition" not in ids(result)
    assert "cross-account-no-external-id" not in ids(result)


def test_own_account_not_cross_account():
    assert "cross-account-no-condition" not in ids(audit([allow()]))


def test_no_owner_setting_no_cross_account_finding():
    settings = good_settings()
    del settings["owner_account_id"]
    st = allow(Principal={"AWS": "arn:aws:iam::999988887777:root"},
               Condition={})
    result = audit_policy(policy(st), settings=settings)
    assert "cross-account-no-condition" not in ids(result)


# ------------------------------------------------------------- conditions

@pytest.mark.parametrize("cidr,finding", [("0.0.0.0/0", "condition-any-ip"),
                                          ("::/0", "condition-any-ip"),
                                          ("10.0.0.0/8", "condition-broad-ip")])
def test_source_ip_conditions(cidr, finding):
    st = allow(Condition={"IpAddress": {"aws:SourceIp": cidr}})
    assert finding in ids(audit([st]))


def test_narrow_source_ip_ok():
    st = allow(Condition={"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}})
    result = audit([st])
    assert "condition-any-ip" not in ids(result)
    assert "condition-broad-ip" not in ids(result)


def test_allow_insecure_transport():
    st = allow(Condition={"Bool": {"aws:SecureTransport": "false"}})
    assert "allow-insecure-transport" in ids(audit([st]))


def test_referer_only_condition():
    st = allow(Condition={"StringLike": {"aws:Referer": "https://x.example/*"}})
    assert "referer-only-condition" in ids(audit([st]))


def test_useragent_only_condition():
    st = allow(Condition={"StringLike": {"aws:UserAgent": "MyApp*"}})
    assert "useragent-only-condition" in ids(audit([st]))


def test_wildcard_prefix_condition():
    st = allow(Action="s3:ListBucket", Resource=BUCKET,
               Condition={"StringLike": {"s3:prefix": "*"}})
    assert "wildcard-prefix-condition" in ids(audit([st]))


def test_allow_no_condition():
    st = allow(Condition={})
    assert "allow-no-condition" in ids(audit([st]))


def test_sensitive_action_no_condition():
    st = allow(Action="s3:DeleteObject", Condition={})
    assert "sensitive-action-no-condition" in ids(audit([st]))


def test_sensitive_action_with_condition_ok():
    st = allow(Action="s3:DeleteObject")
    assert "sensitive-action-no-condition" not in ids(audit([st]))


# ------------------------------------------------- transport / encryption

def test_no_secure_transport_deny():
    assert "no-secure-transport-deny" in ids(audit([allow()]))


def test_secure_transport_deny_present():
    deny = {"Sid": "D1", "Effect": "Deny", "Principal": "*",
            "Action": "s3:*", "Resource": [BUCKET, OBJECTS],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    result = audit([allow(), deny])
    assert "no-secure-transport-deny" not in ids(result)
    assert result["config"]["secure_transport_deny"] is True


def test_no_encryption_deny_when_put_allowed():
    st = allow(Action="s3:PutObject")
    assert "no-encryption-deny" in ids(audit([st]))


def test_no_encryption_deny_not_flagged_for_read_only():
    assert "no-encryption-deny" not in ids(audit([allow()]))


def test_putobject_no_encryption_condition_no_default_encryption():
    settings = good_settings(encryption={"enabled": False})
    st = allow(Action="s3:PutObject")
    result = audit_policy(policy(st), settings=settings)
    assert "putobject-no-encryption-condition" in ids(result)


def test_putobject_with_encryption_condition_ok():
    settings = good_settings(encryption={"enabled": False})
    st = allow(Action="s3:PutObject",
               Condition={"StringEquals": {
                   "aws:PrincipalOrgID": "o-org1",
                   "s3:x-amz-server-side-encryption": "aws:kms"}})
    result = audit_policy(policy(st), settings=settings)
    assert "putobject-no-encryption-condition" not in ids(result)


def test_putobject_default_encryption_covers_condition():
    st = allow(Action="s3:PutObject")
    assert "putobject-no-encryption-condition" not in ids(audit([st]))


def test_kms_no_key_condition():
    settings = good_settings(encryption={
        "enabled": True, "type": "aws:kms", "bucket_key_enabled": True})
    st = allow(Action="s3:PutObject")
    result = audit_policy(policy(st), settings=settings)
    assert "kms-no-key-condition" in ids(result)
    assert "encryption-kms-no-key" in ids(result)


# ---------------------------------------------------------- policy shape

def test_missing_version():
    result = audit_policy(policy(allow(), version=None),
                          settings=good_settings())
    assert "missing-version" in ids(result)


def test_old_version():
    result = audit_policy(policy(allow(), version="2008-10-17"),
                          settings=good_settings())
    assert "old-version" in ids(result)


def test_no_statements():
    result = audit_policy(policy(), settings=good_settings())
    assert "no-statements" in ids(result)
    assert result["config"]["statements"] == 0


def test_missing_sid():
    st = allow()
    del st["Sid"]
    assert "missing-sid" in ids(audit([st]))


def test_duplicate_sid():
    assert "duplicate-sid" in ids(audit([allow(), allow()]))


def test_invalid_effect():
    st = allow(Effect="Maybe")
    assert "invalid-effect" in ids(audit([st]))


def test_missing_action():
    st = allow()
    del st["Action"]
    assert "missing-action" in ids(audit([st]))


def test_missing_resource():
    st = allow()
    del st["Resource"]
    assert "missing-resource" in ids(audit([st]))


def test_missing_principal():
    st = allow()
    del st["Principal"]
    assert "missing-principal" in ids(audit([st]))


def test_unconditioned_public_deny():
    st = {"Sid": "D1", "Effect": "Deny", "Principal": "*",
          "Action": "s3:DeleteObject", "Resource": OBJECTS}
    assert "unconditioned-public-deny" in ids(audit([allow(), st]))


# --------------------------------------------------------------- settings

def test_settings_not_provided():
    result = audit_policy(policy(allow()))
    assert "settings-not-provided" in ids(result)
    assert result["config"]["settings_provided"] is False


@pytest.mark.parametrize("key,finding", [
    ("block_public_acls", "pab-block-public-acls"),
    ("ignore_public_acls", "pab-ignore-public-acls"),
    ("block_public_policy", "pab-block-public-policy"),
    ("restrict_public_buckets", "pab-restrict-public-buckets")])
def test_public_access_block_each_flag(key, finding):
    pab = dict(GOOD_SETTINGS["public_access_block"])
    pab[key] = False
    result = audit([allow()], settings=good_settings(public_access_block=pab))
    assert finding in ids(result)
    assert result["config"]["public_access_block_complete"] is False


def test_encryption_disabled():
    result = audit([allow()],
                   settings=good_settings(encryption={"enabled": False}))
    assert "encryption-disabled" in ids(result)


def test_encryption_sse_s3():
    result = audit([allow()], settings=good_settings(
        encryption={"enabled": True, "type": "AES256"}))
    assert "encryption-sse-s3" in ids(result)


def test_bucket_key_disabled():
    enc = dict(GOOD_SETTINGS["encryption"], bucket_key_enabled=False)
    result = audit([allow()], settings=good_settings(encryption=enc))
    assert "bucket-key-disabled" in ids(result)


def test_versioning_disabled():
    result = audit([allow()], settings=good_settings(
        versioning={"enabled": False, "mfa_delete": False}))
    assert "versioning-disabled" in ids(result)


def test_versioning_suspended():
    result = audit([allow()], settings=good_settings(
        versioning={"status": "Suspended"}))
    assert "versioning-disabled" in ids(result)


def test_mfa_delete_disabled():
    result = audit([allow()], settings=good_settings(
        versioning={"enabled": True, "mfa_delete": False}))
    assert "mfa-delete-disabled" in ids(result)


def test_logging_disabled():
    result = audit([allow()],
                   settings=good_settings(logging={"enabled": False}))
    assert "logging-disabled" in ids(result)


def test_logging_same_bucket():
    result = audit([allow()], settings=good_settings(logging={
        "enabled": True, "target_bucket": GOOD_SETTINGS["bucket_name"],
        "target_prefix": "logs/"}))
    assert "logging-same-bucket" in ids(result)


def test_logging_no_prefix():
    result = audit([allow()], settings=good_settings(logging={
        "enabled": True, "target_bucket": "other-logs"}))
    assert "logging-no-prefix" in ids(result)


def test_lifecycle_missing():
    result = audit([allow()],
                   settings=good_settings(lifecycle={"enabled": False}))
    assert "lifecycle-missing" in ids(result)


def test_lifecycle_no_abort_multipart():
    result = audit([allow()], settings=good_settings(lifecycle={
        "enabled": True, "noncurrent_version_expiration_days": 90}))
    assert "lifecycle-no-abort-multipart" in ids(result)


def test_lifecycle_no_noncurrent_expiration():
    result = audit([allow()], settings=good_settings(lifecycle={
        "enabled": True, "abort_incomplete_multipart_upload_days": 7}))
    assert "lifecycle-no-noncurrent-expiration" in ids(result)


@pytest.mark.parametrize("grant,finding,severity", [
    ("http://acs.amazonaws.com/groups/global/AllUsers READ",
     "acl-public-allusers", "high"),
    ("http://acs.amazonaws.com/groups/global/AllUsers FULL_CONTROL",
     "acl-public-allusers", "critical"),
    ("http://acs.amazonaws.com/groups/global/AuthenticatedUsers READ",
     "acl-authenticated-users", "high")])
def test_public_acl_grants(grant, finding, severity):
    result = audit([allow()], settings=good_settings(acl_grants=[grant]))
    match = [f for f in result["findings"] if f["id"] == finding]
    assert match and match[0]["severity"] == severity


def test_object_ownership_not_enforced():
    result = audit([allow()],
                   settings=good_settings(object_ownership="ObjectWriter"))
    assert "object-ownership-not-enforced" in ids(result)


@pytest.mark.parametrize("methods,severity", [(["GET"], "low"),
                                              (["GET", "PUT"], "medium"),
                                              (["DELETE"], "medium")])
def test_cors_wildcard_origin(methods, severity):
    result = audit([allow()], settings=good_settings(cors_rules=[
        {"allowed_origins": ["*"], "allowed_methods": methods}]))
    match = [f for f in result["findings"] if f["id"] == "cors-wildcard-origin"]
    assert match and match[0]["severity"] == severity


def test_website_hosting_enabled():
    result = audit([allow()],
                   settings=good_settings(website_hosting_enabled=True))
    assert "website-hosting-enabled" in ids(result)


def test_object_lock_disabled():
    result = audit([allow()],
                   settings=good_settings(object_lock_enabled=False))
    assert "object-lock-disabled" in ids(result)


# ------------------------------------------------------------- audit_text

def test_audit_text_round_trip():
    result = audit_text(json.dumps(GOOD_POLICY), "x",
                        settings_text=json.dumps(GOOD_SETTINGS))
    assert result["score"] == 100
    assert result["name"] == "x"


def test_audit_text_bad_policy_json():
    with pytest.raises(ValueError):
        audit_text("{nope")


def test_audit_text_bad_settings_json():
    with pytest.raises(ValueError):
        audit_text(json.dumps(GOOD_POLICY), settings_text="{nope")


def test_score_floor_zero_and_counts():
    result = run_demo("bad")
    assert result["score"] == 0
    assert sum(result["counts"].values()) == len(result["findings"])


def test_findings_sorted_by_severity():
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    severities = [order[f["severity"]] for f in run_demo("bad")["findings"]]
    assert severities == sorted(severities)


def test_every_finding_has_fix_and_evidence():
    for f in run_demo("bad")["findings"]:
        assert f["fix"] and f["evidence"] and f["title"] and f["detail"]
        assert f["points"] > 0


# ------------------------------------------------------------------ db

def test_db_round_trip(tmp_path):
    path = str(tmp_path / "audits.db")
    with dbmod.init_db(path) as conn:
        aid = dbmod.save_audit(conn, run_demo("mixed"))
        listed = dbmod.list_audits(conn)
        fetched = dbmod.get_audit(conn, aid)
    assert listed[0]["id"] == aid
    assert fetched["score"] == 58
    assert fetched["counts"]
    assert fetched["config"]["statements"] == 5


def test_db_missing_audit(tmp_path):
    with dbmod.init_db(str(tmp_path / "a.db")) as conn:
        assert dbmod.get_audit(conn, 999) is None


# ---------------------------------------------------------------- report

def test_markdown_report():
    md = to_markdown(run_demo("mixed"))
    assert "# S3 Bucket Policy Audit" in md
    assert "58/100" in md
    assert "BY: KADIM Mohamed" in md
    assert "public" in md.lower()


def test_markdown_report_no_findings():
    assert "No findings" in to_markdown(run_demo("good"))


# ------------------------------------------------------------------- cli

def test_cli_demo_no_save(capsys):
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "100/100 grade A" in capsys.readouterr().out


def test_cli_list_demos(capsys):
    assert cli.main(["--list-demos"]) == 0
    out = capsys.readouterr().out
    assert "good" in out and "mixed" in out and "bad" in out


def test_cli_no_args_returns_2(capsys):
    assert cli.main([]) == 2


def test_cli_file_and_out(tmp_path, capsys):
    policy_file = tmp_path / "policy.json"
    settings_file = tmp_path / "settings.json"
    out_file = tmp_path / "report.md"
    policy_file.write_text(json.dumps(GOOD_POLICY))
    settings_file.write_text(json.dumps(GOOD_SETTINGS))
    rc = cli.main(["--file", str(policy_file), "--settings",
                   str(settings_file), "--out", str(out_file), "--no-save"])
    assert rc == 0
    assert "100/100" in capsys.readouterr().out
    assert "BY: KADIM Mohamed" in out_file.read_text()


def test_cli_missing_file_returns_1(capsys):
    assert cli.main(["--file", "/nonexistent/policy.json",
                     "--no-save"]) == 1
    assert "Error" in capsys.readouterr().err


def test_cli_bad_json_returns_1(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    assert cli.main(["--file", str(bad), "--no-save"]) == 1


# ------------------------------------------------------------------- app

@pytest.fixture()
def client(tmp_path):
    app = create_app(db_path=str(tmp_path / "app.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_app_index(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"S3 Bucket Policy Auditor" in resp.data
    assert b"KADIM Mohamed" in resp.data


def test_app_demo_flow(client):
    resp = client.post("/audit", data={"demo": "good"})
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"])
    assert page.status_code == 200
    assert b"100/100" in page.data
    assert b"No findings" in page.data


def test_app_unknown_demo_404(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404


def test_app_custom_audit_and_markdown(client):
    resp = client.post("/audit", data={
        "name": "My bucket", "input": json.dumps(GOOD_POLICY),
        "settings": json.dumps(GOOD_SETTINGS)})
    assert resp.status_code == 302
    md = client.get(resp.headers["Location"] + ".md")
    assert md.status_code == 200
    assert b"BY: KADIM Mohamed" in md.data


def test_app_bad_json_400(client):
    resp = client.post("/audit", data={"input": "{nope", "settings": ""})
    assert resp.status_code == 400
    assert b"Could not audit" in resp.data


def test_app_missing_audit_404(client):
    assert client.get("/audit/999").status_code == 404
    assert client.get("/audit/999.md").status_code == 404


def test_app_history_listed(client):
    client.post("/audit", data={"demo": "bad"})
    index = client.get("/")
    assert b"dangerous bucket" in index.data
