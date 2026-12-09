# Changelog

## Unreleased

- Tests run on GitHub Actions for Python 3.10 to 3.12.
- Failure case C11: a PO received by the supplier but never acknowledged or shipped.

## 0.4 (December 2026)

- Role import (`scirm/roles_import.py`): reads Dynamics 365 role exports and Entra ID user exports and builds the access model through `role_map.json`.
- New access checks: disabled accounts with ERP roles, ERP users with no Entra account, unmapped roles.
- Stale purchase orders: no 855 or 856 after 5 business days (`--stale-days`).
- `run.py` options: `--d365-roles`, `--entra-users`, `--role-map`, `--stale-days`.
- Example exports in `scirm/examples/` (fictitious). 52 tests.
- Speed figures in the README and `docs/comparison.md` now match `speed.json` (5.04 s vs 8.90 s).
- Seed 42 results unchanged: 191 findings, 37 alerts.

## 0.3 (November 2026)

- Separation of duties, dormant accounts, role-based release, hash-chained audit log.
- Results across 16 seeds; comparison and speed tests against x12-doctor.

## 0.2

- Pre-validation, 997 and error decoding, trace IDs, lag, tiered alerts, issue register.

## 0.1

- Synthetic X12 generator and three-layer detector.
