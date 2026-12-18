"""CLI: python cli.py --demo good | --file policy.json [--settings s.json]"""
import argparse
import os
import sys
import db as dbmod
from checker import audit_text
from demo_data import DEMO_BUCKETS, run_demo
from report import to_markdown
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "s3_audits.db")


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Offline S3 bucket policy auditor (your own buckets only)")
    p.add_argument("--demo", choices=sorted(DEMO_BUCKETS))
    p.add_argument("--list-demos", action="store_true")
    p.add_argument("--file", help="file with your bucket policy JSON")
    p.add_argument("--settings", help="optional bucket settings JSON file "
                   "(public access block, encryption, versioning, ...)")
    p.add_argument("--name", default="My S3 bucket")
    p.add_argument("--out", help="write Markdown report")
    p.add_argument("--list", action="store_true", help="list saved audits")
    p.add_argument("--no-save", action="store_true")
    a = p.parse_args(argv)
    if a.list_demos:
        print("\n".join(sorted(DEMO_BUCKETS)))
        return 0
    if a.list:
        with dbmod.init_db(DB) as c:
            for r in dbmod.list_audits(c):
                print(f"#{r['id']} {r['name']} {r['score']}/100 "
                      f"{r['grade']} {r['created_at']}")
        return 0
    try:
        if a.demo:
            result = run_demo(a.demo)
        elif a.file:
            with open(a.file, encoding="utf-8") as fh:
                policy_text = fh.read()
            settings_text = None
            if a.settings:
                with open(a.settings, encoding="utf-8") as fh:
                    settings_text = fh.read()
            result = audit_text(policy_text, a.name,
                                settings_text=settings_text)
        else:
            p.print_help()
            return 2
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print(f"{result['name']}: {result['score']}/100 grade {result['grade']}")
    for f in result["findings"]:
        print(f"[{f['severity']}] {f['title']} ({f['resource']}) "
              f"— Fix: {f['fix']}")
    if not result["findings"]:
        print("No findings.")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(result))
        print(f"Report written to {a.out}")
    if not a.no_save:
        with dbmod.init_db(DB) as c:
            print(f"Saved as audit #{dbmod.save_audit(c, result)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
