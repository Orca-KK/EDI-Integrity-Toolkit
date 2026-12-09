#!/usr/bin/env python3
"""Build an access model from Dynamics 365 role assignments and Microsoft Entra ID users.

Reads two CSV exports, maps product role names to the duties the review checks
(role_map.json), and writes the access model that access.py reviews.

Usage:
  python scirm/roles_import.py --d365 scirm/examples/d365_user_roles.csv \
      --entra scirm/examples/entra_users.csv --map scirm/examples/role_map.json \
      --out access.json --review --as-of 2026-12-01
"""
from __future__ import annotations

import argparse
import csv
import json
from datetime import date
from pathlib import Path

from findings import Finding

# Column names differ between export tools and versions; the first match wins.
D365_COLUMNS = {
    "user": ["User ID", "USERID", "UserId", "User"],
    "role": ["Role name", "Security role", "SECURITYROLENAME", "SECURITYROLEIDENTIFIER", "Role"],
    "email": ["Email", "User email", "Network alias", "NETWORKALIAS", "UPN"],
}
ENTRA_COLUMNS = {
    "upn": ["userPrincipalName", "User principal name", "UPN"],
    "enabled": ["accountEnabled", "Account enabled", "Block sign in"],
    "last_sign_in": ["lastSignInDateTime", "Last sign-in", "Last sign in", "signInActivity"],
    "groups": ["groups", "Groups", "memberOf"],
}


def _pick(header: list[str], names: list[str]) -> str | None:
    lower = {h.strip().lower(): h for h in header}
    return next((lower[n.lower()] for n in names if n.lower() in lower), None)


def _read(path: Path, columns: dict[str, list[str]], required: tuple[str, ...]) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    header = list(rows[0].keys()) if rows else []
    found = {k: _pick(header, v) for k, v in columns.items()}
    missing = [k for k in required if not found[k]]
    if missing:
        raise ValueError(f"{Path(path).name}: no column for {', '.join(missing)} "
                         f"(expected one of: {'; '.join(', '.join(columns[m]) for m in missing)})")
    return [{k: (r.get(c) or "").strip() for k, c in found.items() if c} for r in rows]


def _key(user_or_upn: str) -> str:
    """Match D365 user IDs to Entra UPNs: case-insensitive, domain removed."""
    return user_or_upn.strip().lower().split("@")[0]


def _enabled(value: str, column_is_block: bool) -> bool:
    v = value.strip().lower()
    truthy = v in ("true", "yes", "1", "enabled")
    return not truthy if column_is_block else truthy


def _date(value: str) -> str | None:
    """Accept 2026-07-06, 2026-07-06T14:03:00Z or 7/6/2026; return YYYY-MM-DD."""
    v = value.strip()
    if not v:
        return None
    if "/" in v:
        m, d, y = v.split(" ")[0].split("/")
        return f"{int(y):04d}-{int(m):02d}-{int(d):02d}"
    return v[:10]


def load_d365(path: Path) -> list[dict]:
    return _read(path, D365_COLUMNS, ("user", "role"))


def load_entra(path: Path) -> list[dict]:
    rows = _read(path, ENTRA_COLUMNS, ("upn",))
    with open(path, newline="", encoding="utf-8-sig") as f:
        header = next(csv.reader(f))
    block = (_pick(header, ENTRA_COLUMNS["enabled"]) or "").lower() == "block sign in"
    for r in rows:
        r["enabled"] = _enabled(r["enabled"], block) if "enabled" in r else True
        r["last_sign_in"] = _date(r.get("last_sign_in", ""))
        r["groups"] = [g.strip() for g in r.get("groups", "").split(";") if g.strip()]
    return rows


def build_model(d365: list[dict], entra: list[dict], role_map: dict) -> tuple[dict, list[Finding]]:
    """Return (access model, import findings). Anything that cannot be mapped is reported, never dropped."""
    product_roles = role_map.get("roles", {})
    findings: list[Finding] = []
    users: dict[str, dict] = {}

    ids = {_key(r["upn"]): r for r in entra}
    for r in d365:
        uid = _key(r.get("email") or r["user"])
        u = users.setdefault(uid, {"id": uid, "roles": [], "product_roles": [], "sources": ["d365"]})
        u["product_roles"].append(r["role"])
    for r in entra:
        uid = _key(r["upn"])
        u = users.setdefault(uid, {"id": uid, "roles": [], "product_roles": [], "sources": []})
        u["sources"].append("entra")
        u["product_roles"] += r["groups"]

    for u in users.values():
        for name in u["product_roles"]:
            mapped = product_roles.get(name)
            if mapped is None:
                findings.append(Finding("iam:unmapped_role", "", u["id"], name,
                                        f"{u['id']} holds '{name}', which role_map.json does not map to any duty"))
                continue
            for role in mapped:
                if role not in u["roles"]:
                    u["roles"].append(role)
        ident = ids.get(u["id"])
        if ident is None:
            findings.append(Finding("iam:no_identity_record", "", u["id"], ",".join(u["product_roles"]),
                                    f"{u['id']} has Dynamics 365 roles but no matching Entra ID account"))
            continue
        u["last_sign_in"] = ident["last_sign_in"]
        u["enabled"] = ident["enabled"]
        if not ident["enabled"] and u["roles"]:
            findings.append(Finding("iam:disabled_with_roles", "", u["id"], ",".join(u["roles"]),
                                    f"{u['id']} is disabled in Entra ID but still holds "
                                    f"{', '.join(u['product_roles'])}"))

    model = {
        "permissions": role_map["permissions"],
        "users": [{k: v for k, v in u.items() if k != "sources"} for u in sorted(users.values(), key=lambda x: x["id"])],
        "sod_rules": role_map.get("sod_rules", []),
        "privileged": role_map.get("privileged", []),
        "dormant_days": role_map.get("dormant_days", 90),
    }
    return model, findings


def import_access(d365: Path, entra: Path, role_map: Path) -> tuple[dict, list[Finding]]:
    return build_model(load_d365(d365), load_entra(entra), json.loads(Path(role_map).read_text()))


def main() -> None:
    import access
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--d365", required=True, help="Dynamics 365 user role assignment export (CSV)")
    ap.add_argument("--entra", required=True, help="Entra ID user export (CSV)")
    ap.add_argument("--map", required=True, help="role_map.json: product roles -> duties")
    ap.add_argument("--out", help="write the access model here (JSON)")
    ap.add_argument("--review", action="store_true", help="also run the access review and print findings")
    ap.add_argument("--as-of", help="review date (YYYY-MM-DD); default today")
    a = ap.parse_args()

    model, findings = import_access(Path(a.d365), Path(a.entra), Path(a.map))
    if a.out:
        Path(a.out).write_text(json.dumps(model, indent=2))
        print(f"wrote {a.out}: {len(model['users'])} users")
    if a.review:
        findings += access.review(model, date.fromisoformat(a.as_of) if a.as_of else None)
    for f in findings:
        print(f"{f.key}: {f.detail}")


if __name__ == "__main__":
    main()
