# EDI Integrity Toolkit

[![tests](https://github.com/Orca-KK/EDI-Integrity-Toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/Orca-KK/EDI-Integrity-Toolkit/actions/workflows/tests.yml)

Checks X12 supply-chain EDI for fraud, errors and delays before they reach the ERP or trigger a payment. Built for small and mid-sized manufacturers and distributors without a security team.

Version 0.4 · Python 3.10+ · standard library only · MIT

## What it does

- **Detects fraud and integrity problems:** changed remit-to addresses, duplicate or inflated invoices, invoices with no shipment, diverted shipments, look-alike senders, replayed files.
- **Decodes errors:** 997 codes and translator errors become a meaning, a fix and an owner.
- **Pre-validates orders:** unmapped or zero-padded ship-to IDs and delivery dates inside the agreed lead time.
- **Measures lag:** median and 95th-percentile time to 997 and 855, per partner. Flags purchase orders with no 855 or 856 after 5 business days.
- **Sends fewer, better alerts:** grouped, tiered P1 to P4, and held if they contradict themselves.
- **Controls access:** separation-of-duties review, dormant admin accounts, role-based release of held documents, hash-chained audit log.
- **Imports roles:** reads Dynamics 365 role exports and Entra ID user exports. Flags disabled accounts that still hold ERP roles, ERP users with no Entra account, and unmapped roles.

## Results (synthetic data)

- 745 of 747 planted problems caught across 16 datasets (37,712 files), with no false alarms.
- 191 findings grouped into 37 alerts, all decoded.
- On the same data, x12-doctor, an open-source format checker, caught 81 of 747 (mostly replayed files) and was about 1.8 times slower (8.9 s vs 5.0 s). See [docs/comparison.md](docs/comparison.md).

The generator and detector were written together, so these figures show the rules work as designed, not how they perform on real trading data.

## Quick start

```bash
python generator/edi_synth.py --out sample --seed 42
python scirm/run.py --edi sample/edi --master sample/master_data.json --out results --labels sample/labels.csv
python -m unittest discover -s tests
```

Open `results/report.md` for the summary.

Access review from D365 and Entra ID exports (example files are fictitious):

```bash
python scirm/roles_import.py --d365 scirm/examples/d365_user_roles.csv \
    --entra scirm/examples/entra_users.csv --map scirm/examples/role_map.json \
    --out access.json --review --as-of 2026-12-01
```

Add `--d365-roles`, `--entra-users` and `--role-map` to `scirm/run.py` to include it in the full run. Keep your real role map in `scirm/role_map.json` (git-ignored).

Failure cases C1-C11:

```bash
python scirm/cases.py --master sample/master_data.json --out cases
python scirm/run.py --edi cases/edi --master cases/master_data.json --out results_cases \
    --translator-errors cases/translator_errors.jsonl --local-codes scirm/local_codes.example.json \
    --register results_cases/issues.csv --access cases/access.json --audit-log cases/audit.jsonl
```

## Layout

- `generator/` fake but realistic X12 traffic (850, 855, 856, 810, 997) with labeled anomalies
- `detector/` structure, business-rule and change checks
- `scirm/` pre-validation, decoding, lag, alerts, access controls, issue register
- `benchmarks/` head-to-head tests against x12-doctor
- `register/issues.csv` issue register, seeded with anonymized patterns
- `docs/` rules, results, threat model (STRIDE and MITRE ATT&CK) and the x12-doctor comparison

## Next

- Version 0.5: D365 batch-job history, ticket-queue entries, business-hours lag windows, written guide
- Alert delivery to chat and tickets; HTTP API
- Behavior scoring per trading partner
- Pilot on a company's own data

## Limits

- Synthetic data only so far; real accuracy needs a pilot.
- A practical subset of X12 004010, not checked against any partner's implementation guide.
- Reads a whole folder at once. Stale orders count business days; 997 and 855 windows still count weekends.
- Role import tested on example exports only.

## Data

No real EDI, partner names, prices, bank details or employer data. Generated files are marked as test data (ISA15 = T). Not affiliated with ASC X12.

## License

MIT, © 2026 Ken Ntwiga.
