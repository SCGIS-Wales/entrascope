"""Posture assessment: what every application holds, and what must change.

Collection writes what Microsoft Graph said to disk. Everything after that
reads only from disk, so a run can be analysed again without a tenant and every
finding points at stored evidence. See docs/steering/assessment.md.
"""
