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
