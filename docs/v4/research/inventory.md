# Inspect one archive generation at a time

A hybrid name on the first recipient cannot tell you whether another
recipient can recover the same data key. This source-tree tool inspects
**every declared recipient** in up to 32 explicitly named v4 envelopes of
at most 16 MiB each. It never uses credentials, walks directories, stores
keys or publishes changes. File inspection is **unauthenticated**.
Treat filenames and the local filesystem as operator-controlled. Only use
authorized local files.

## Rehearse three cases

In a reviewed source checkout with the development dependencies installed,
run the following commands. No input files or network access are needed.

```console
python -m tools.pq_inventory --demo
python -m tools.pq_inventory --demo --format cbom
python -m tools.pq_migration
```

| Synthetic generation | Expected observation | Next decision |
| --- | --- | --- |
| Hybrid primary with classical escrow | A classical path remains | Plan a fresh-key migration |
| Hybrid recipient after rewrap | Historical classical wrap of this data key | Plan a fresh-key migration |
| Re-encrypted with two hybrid recipients | Both declared paths are recognized | Obtain private readback evidence |

The demo signs and verifies a [bounded migration](migration.md), reopens
the target with both identities and checks the content and key change.
Its inventory view deliberately reports only structural evidence. The
`reviewed` history on the fresh example concerns its new data key. Older
copies of the plaintext can still be exposed.

## Run a read-only inventory

```console
python -m tools.pq_inventory --years 10 2 12 --gate archive.cs4
python -m tools.pq_inventory --years 10 2 12 --format cbom archive.cs4
```

The example assumes ten years of confidentiality, two years to migrate
and a twelve-year planning horizon. The horizon is a scenario chosen by
the owner. The tool flags overlap at or above the boundary. With
`--fixed-expiry` it counts only remaining lifetime. See the
[planning model](platform.md#prioritize-without-a-speculative-quantum-date).
Timing does not override the structural gate.

Use one history assumption per batch. Keep different tenants, purposes
and histories separate. Indexes refer to input order. Maintain the mapping,
immutable object versions and trusted digests in a private catalog outside
this export. Verify that input snapshots have not changed between runs.

| History | Meaning |
| --- | --- |
| `unknown` | Default. Establish backup, escrow and earlier key history first. |
| `shared-classical` | The current data key previously had a classical wrap. Removing that recipient cannot change the data key. |
| `exposure-reported` | Escalate for incident review even if current recipients appear acceptable. |
| `reviewed` | The operator has separately examined this key's history. The tool cannot verify that assertion. |

The only recognized path labels are the SDK's four local HPKE suites
under its default provider ID or the lab ID. A service, custom provider,
quorum or hierarchy yields an unknown path. Reconstruct the actual
threshold, custody and fallback relationships before making claims.
A forged header could name a known suite. Even a candidate needs
independent policy, authorization, generation and authentication checks.

With `--gate`, an unresolved path or history exits 1. Invalid or
incomplete input exits 2 and yields no partial inventory. Exit 0 means
the selected structural check passed, or reporting completed without
`--gate`. No exit code authorizes promotion, revocation or deletion.

## Export and verify a CBOM

The [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) export describes
the known algorithm components of the declared suites. It omits filenames,
key references, tenant labels, payloads, ciphertext digests and raw provider
strings. The count of unknown paths stays visible. Protect the output as
architecture metadata. The separate JSON report carries path decisions
and references to the algorithm components. Its digest covers the sorted,
compact JSON representation of the CBOM encoded in UTF-8. It identifies an
algorithm set, so unrelated envelopes may have the same digest.

Generate the file in the development environment. Validate with the
distribution's locked release tooling in a separate environment.

```console
python -m tools.pq_inventory --demo --format cbom > cbom.json
```

```python
from pathlib import Path
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

validator = JsonStrictValidator(SchemaVersion.V1_6)
errors = validator.validate_str(Path("cbom.json").read_text("utf-8-sig"))
if errors is not None:
    raise ValueError(errors)
```

Schema validation checks structure. It cannot verify a declaration,
discover undeclared recovery paths or establish the history of a key.
