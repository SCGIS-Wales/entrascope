# Posture assessment

`entrascope assess` answers one question from facts: which applications in a
tenant are safe to connect to, and what must change on each one that is not.
Every request it makes to the tenant is a read.

## Shape

1. **Collect.** `assess/collect.py` calls `graph_sdk.py` and writes what
   Microsoft Graph said, one JSON Lines file for each source, into a run folder
   with a manifest.
2. **Analyse.** Everything after collection reads only from that folder.

A run can therefore be analysed again without a tenant, and every finding
points at stored evidence. One run covers one tenant, and identifiers are never
joined across tenants.

## The identity it runs as

A dedicated application, separate from the provisioner, holding the read
permissions listed under `assess` in `config/capabilities.yaml` and nothing
else. Give it a certificate, or workload identity federation in a pipeline. It
also needs the Attribute Assignment Reader directory role, without which
Microsoft Graph answers a request for custom security attributes with an empty
value rather than a refusal.

Preflight refuses an application identity that holds anything able to change
the tenant. It reads the token, and it reads the identity's own assignments as
well, because a permission on a resource other than Microsoft Graph is not in
the token. The test is an allow list: a permission passes only when its name
matches `read_only_permission`, so a name nobody has seen before is refused.

A signed in person is accepted with a warning. That is for development.

## What a source can be

| State | Meaning |
| --- | --- |
| collected | Everything asked for arrived |
| partial | Some objects or pages could not be read, and they are named |
| denied | This identity may not read it |
| unlicensed | The tenant has no licence for it |
| unproven | Every answer was empty, which a missing permission also produces |
| failed | No usable answer |

Only `collected` supports a clean result. A check whose source is in any other
state is reported as not assessed, never as passed.

## A run

A run lives under `~/.entra/assess/<tenant>/<run>/`, named for when it was
collected. Folders are 0700 and files 0600, and one that anybody else can read
is refused.

| Path | Holds |
| --- | --- |
| `raw/<source>.jsonl` | What Microsoft Graph said, one row to a line |
| `manifest.json` | Tenant, time, identity, versions, the state of every source |
| `unity-inventory.json` | The Unity Deploy export, where one was given |
| `run.db` | The analysis, in SQLite. Rebuilt whole by `assess analyse` |

The manifest is written last. A collection that stopped halfway has none, and
is never analysed. The first characters of a secret are dropped before anything
is written.

Dates are judged as of the day of collection, so analysing an old run again
gives the answer that was true then.

## Classes and provenance

`classify.py` puts every object in one class before anything else happens.
Microsoft's own service principals are most of a tenant and are never asked
about one at a time.

The Unity Deploy inventory decides provenance, matched on the application
identifier. A unique name in the Unity Deploy pattern that the inventory does
not know is a claim, and a finding. Without an inventory, provenance is not
assessed. The export is a list of objects with `appId`, `uniqueName`,
`tenantId` and `applicationId`, and those names are in `sources.yaml`.

## Checks

A check is a query in `checks.yaml`, with its gate, the sources it needs and
the action for the owner. `checks.py` runs them all and knows none of them.

What a check found stands, however much else it could not see. An object that a
source could not be read for is listed as not assessed unless the check found
something on it anyway. A check for something missing is marked `absence` and
says nothing about such an object, because everything seems to be missing where
nobody could look.

## Permissions

`permissions.py` writes one row for each grant and sums up nothing. A row names
the holder, the resource, the form the grant takes and how it acts: as the
application itself, or as a person who signed in.

The tier of a Microsoft Graph application permission comes from a published
dataset. The dataset is not part of this package, because its licence differs.
`tiers.yaml` pins its address and digest, collect downloads it once, and
`--tiering-dataset` takes a copy where there is no internet. Without it the
checks that need a tier are not assessed. A permission of our own takes its
level from the last part of its name, and a name outside the convention counts
as admin.

## Powers

`powers.yaml` names five powers, and the permissions and directory role actions
that give each one. `powers.py` follows them through groups, ownership and
control of another identity until nothing new turns up. A name that looks like
a power and is not in the map is raised for review as CRE-06.

## Conditional Access

`coverage.py` works out who each policy targets, for an application as the
thing signed in to and as the thing that signs in. It is a static reading, not
a simulation. A filter rule it does not understand gives not assessed.

## Surface and usage

The hosts in redirect addresses are looked up while a run is collected, by the
name service of that machine, and the answers are kept with the run. An
internal name looked up from outside looks missing, so collect from a machine
that can resolve what your applications use.

## Custom policies

Claims mapping, token lifetime, token issuance, home realm discovery, app
management and consent policies are read with what each is attached to. The
rules are in `config/assess/policies.yaml`.

A weakness is in the policy. Its risk comes from the application. Every
application permission, delegated grant, directory role, group and offered
permission is counted, and the policies view lists them all. The same weakness
is high on an application with a tier 0 grant, an admin level or a power over
other identities, medium on one that holds or offers anything, and low on the
rest. A definition nobody can read is unknown and never a pass. So is the risk
of a policy on an application whose permissions could not all be read.

A consent policy open to any application is reported when it allows every
permission, or names one that is tier 0 or confers a power. Naming a resource
or asking for a verified publisher does not clear it.

Reading consent policies needs `Policy.Read.PermissionGrant`, which
`Policy.Read.All` does not cover.

## Temporary names

A name that holds test, temp, delete and similar words, in any case, puts an
application or service principal on the list. The words are in the same file,
and so are words such as latest and template that only look like them.
Everything but the service principals of Microsoft is considered.

| Verdict | Means |
| --- | --- |
| retire | No activity is recorded, or none within `dormant_days` |
| in use | It was active within `dormant_days`, whatever its name says |
| too new to say | It was created within `dormant_days` |
| usage not assessed | The activity report could not be read |

An application that other tenants may use, with no service principal here, is
always usage not assessed.

Entra records the last sign in and not the first, so an application last used
within `trial_days` of its creation is described as looking like a trial. That
is a reason to ask its owner, and not proof. Nothing is ever deleted.

## Posture and decision

| Posture | Means |
| --- | --- |
| Managed | The Unity Deploy inventory knows it |
| Trusted Peer | Nothing hard failed, everything hard was assessed, and the score is high enough |
| Conditional | A hard check for one kind of pairing failed, one could not be made, or the score is low |
| Untrusted | A hard check failed |
| Out of scope | A class that is not judged as a peer |

`highest_level` in `classes.yaml` says how far each posture may go. The weaker
party decides. An open hard finding denies a managed application too. PRO-01 is
the one hard check whose absence refuses nobody, because most tenants do not
have the licence for it. It is still reported as not assessed.

## Tools

The assessment tools answer from stored runs and need no credential. A tool
that lists rows returns them as `result`, and beside them `caveats`, which
names every source that was not read whole. The local
server always has them. The remote server has them only when `assess.enabled`
is set in `server.yaml`, and then only a caller whose token carries the app
role named there can see or call them.

## The ledger

`ledger.db` sits beside the runs of a tenant and records what each run
observed. The state of a finding is worked out from that every time, so the
order in which runs are analysed does not matter. A finding closes when a later
run looked and did not find it. A run that could not look closes nothing.

Where this machine holds runs of several tenants, every command that reads one
asks for `--tenant`. The newest run might be of another tenant than the one
that was meant.

## Operating it

Run it on a schedule with whatever the machine already has, such as cron, a
systemd timer or a pipeline, once for each tenant and under an identity that
can only read. entrascope has no scheduler of its own.

```text
entrascope assess collect
entrascope assess drift --output json
entrascope assess export --to servicenow --out ./reports
entrascope assess export --to splunk --out ./reports
```

A comparison is left out when a source it needs was not read whole in both
runs, and `not_compared` says which. Otherwise one refused source would look
like every grant in the tenant being taken away.

ServiceNow gets one request for each application with a finding of a severity
listed in `config/assess/exports.yaml`. Its correlation identifier stays the
same from run to run. Splunk gets one event on each line, in the form its HTTP
event collector takes. Neither file is sent anywhere, and both are as
confidential as the run.

## The Graph SDK

`graph_sdk.py` reads raw JSON through the request adapter of the v1.0 SDK, for
v1.0 and beta sources alike. Two spikes against a test tenant settled how:

- Relationship reads go in batches of twenty. Sixty reads took 3.0 seconds
  batched and 11.6 seconds as single calls eight at a time. A batch answers 200
  while requests inside it are throttled, so those are retried here.
- Beta sources read correctly through the v1.0 SDK, so the beta package is not
  a dependency.

A page that fails halfway fails the whole read. Half a list of grants reported
as all of them would hide exactly what the assessment is looking for.

## Policy is configuration

Everything in `config/assess/` can be reviewed and changed without touching
code. `sources.yaml` says what is read, which permission each source needs and
which property means what.
