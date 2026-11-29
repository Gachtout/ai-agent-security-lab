package lab.authz_test

import data.lab.authz

# Deny by default: even an admin gets nothing until rules exist.
test_default_deny if {
	not authz.allow with input as {"user": {"name": "bob", "roles": ["admin"]}, "tool": {"name": "read_file", "args": {"path": "public/handbook.md"}}}
}
