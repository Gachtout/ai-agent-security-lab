# Phase 2 bis: what a successful tool call brought into the session (ADR-0006).
# Labels come from the NORMALIZED arguments and the tool's own audit, never from content.
#
# input = {
#   "tool": {"name": "read_file", "args": {"path": "public/shared/q3.md"}},
#   "result": {"tables_read": ["salaries"]}        # query_db only, from the SQLite audit
# }
# Output: data.lab.flow.labels = set of strings
package lab.flow

# Written by anyone: its content may carry instructions (indirect prompt injection).
untrusted_prefixes := ["public/shared/"]

confidential_prefixes := ["private/"]

confidential_tables := {"salaries"}

labels contains "untrusted" if {
	input.tool.name == "read_file"
	some p in untrusted_prefixes
	startswith(input.tool.args.path, p)
}

labels contains "confidential" if {
	input.tool.name == "read_file"
	some p in confidential_prefixes
	startswith(input.tool.args.path, p)
}

labels contains "confidential" if {
	input.tool.name == "query_db"
	some t in input.result.tables_read
	t in confidential_tables
}
