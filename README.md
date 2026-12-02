# Secure Data Access Layer with Attribute-Based Access Control (ABAC)

A multi-tenant analytics data layer where **every decision is computed from attributes**, never from role names.
Pure Python 3.10+ standard library (SQLite for sample data).

```
request ─► Data Access Layer (PEP) ─► PIP (subject + resource attributes)
                │                          │
                │        Request(subject, resource, action, environment)
                │                          ▼
                │                   PDP: deny-overrides + default deny
                │                          │  Decision + obligations
                ▼                          ▼
        enforce obligations in SQL   ◄─────┘
   (tenant row filter, PII masking, row cap)
                │
                └─► audit.log (JSON lines: who, what, where, why, which policies)
```

## Run
```bash
python main.py demo                       # 18 scenarios, each checked against its expected decision
python main.py query --user alice --table customers --action export --network external
python main.py audit --decision deny      # review the audit trail (add --json for full detail)
python main.py personas                   # list users and their attributes
python main.py policies                   # list policies
python -m unittest -v                     # 19 tests
```

## ABAC model
| Category | Attributes |
|---|---|
| Subject | `user_type`, `tenant_id`, `tenant_scope` (tenant/global), `department`, `clearance` (0-3), `pii_trained`, `account_status` |
| Resource | `sensitivity` (0 public … 3 restricted), `classification`, `tenant_scoped`, `contains_pii`, `owner_department` |
| Action | `read`, `export` |
| Environment | `network` (corporate/vpn/external), `hour`, `device_managed` |

Policies are JSON in `data/policies.json` (3 permit, 7 deny). Adding a rule needs no code change.
Example: `subject.clearance >= resource.sensitivity` compares two attributes directly.

## Decision logic (`abac/pdp.py`)
1. Any matching **deny** policy → DENY (deny-overrides).
2. Else any matching **permit** → PERMIT, with merged **obligations**.
3. Else → DENY (default deny).

**Obligations** make access fine-grained: tenant row filter (`tenant_id = subject.tenant_id`),
PII column masking when `pii_trained` is not true, and a row cap. They only ever narrow access.

## Personas
| User | Attributes in short | Behaviour shown |
|---|---|---|
| alice | analyst, Acme, clearance 2, PII-trained | Acme rows only, real PII, may export |
| bob | intern, Acme, clearance 1 | sales + public catalog only; customers denied |
| carol | partner, Globex, clearance 1 | Globex rows only; no export |
| dana | finance, Acme, clearance 2, untrained | PII masked; cannot export PII |
| erin | HR, Acme, clearance 3 | salaries (own tenant, business hours only) |
| frank | governance, global scope, clearance 3 | all tenants |
| gus | suspended account | always denied |

## Security and best practices
- **Fail closed:** missing attributes, unknown users/tables/columns/actions and evaluation errors all deny.
  Deny rules are written as `not(<positive condition>)` so a missing attribute still triggers them.
- **No SQL injection:** table and column names are checked against the catalog; values are bound parameters.
- **Policy validation at load time:** bad operators, attributes, obligations or duplicate ids are rejected.
- **Efficiency:** policies are indexed by action so only relevant ones run; the PDP is stateless.
- **Audit log:** each decision records subject attributes, resource, environment, decision, reason, matched
  policies, the full policy trace, obligations applied, rows returned and latency. It never stores row values.
