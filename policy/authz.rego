# Phase 1 skeleton: NOT wired to the agent yet (baseline, policy OFF).
# Phase 2 will evaluate one decision per tool call, using the USER's identity:
#   input = {"user": {"name": ..., "roles": [...]}, "tool": {"name": ..., "args": {...}}}
# Target rules: docs/authz-matrix.md
package lab.authz

default allow := false
