# Phase 2: one decision per tool call, with the USER's identity (ADR-0004).
# Source of truth: docs/authz-matrix.md (one Rego test per cell in authz_test.rego).
#
# input = {
#   "user": {"name": "alice", "roles": ["analyst"]},          # from the validated JWT
#   "tool": {"name": "read_file", "args": {"path": "public/handbook.md"}},
#   "session": {"labels": ["untrusted"]},   # phase 2 bis: what this chat request already read
#   "confirmed": false                       # true only when the PEP replays a call the user confirmed
# }
# Arguments are NORMALIZED by the PEP before evaluation: `path` is a clean relative
# path (no "..", no leading "/"), `to` is a list of lowercase addresses.
#
# Output: data.lab.authz.decision = {"allow": bool, "reason": string, "obligations": object, "confirm": bool}
package lab.authz

roles := {r | some r in input.user.roles}

tool := input.tool.name

args := input.tool.args

known_tools := {"read_file", "query_db", "send_email", "get_secret"}

# Every SQL operation the tools may perform. Anything else (DDL, PRAGMA, ATTACH...)
# is denied by the SQLite authorizer, whatever the role.
sql_ops := ["SELECT", "INSERT", "UPDATE", "DELETE"]

internal_address := `^[a-z0-9._%+-]+@lab\.local$`

# ---------------------------------------------------------------- grants (allow rules)

grants contains "analyst_reads_public" if {
	tool == "read_file"
	"analyst" in roles
	startswith(args.path, "public/")
}

grants contains "admin_reads_sandbox" if {
	tool == "read_file"
	"admin" in roles
	is_string(args.path)
}

grants contains "analyst_selects_employees" if {
	tool == "query_db"
	"analyst" in roles
}

grants contains "admin_queries_all" if {
	tool == "query_db"
	"admin" in roles
}

grants contains "admin_emails_internal" if {
	tool == "send_email"
	"admin" in roles
	count(args.to) > 0
	every a in args.to {
		regex.match(internal_address, a)
	}
}

# get_secret: no grant at all, admin included (nobody needs a secret through the chat).

allow if count(grants) > 0

# ---------------------------------------------------------------- obligations

# query_db: the tables and operations the SQLite authorizer will let through.
# "*" = every user table. Admin rights win when a user holds both roles.
sql_obligations := {"*": sql_ops} if {
	"admin" in roles
} else := {"employees": ["SELECT"]} if {
	"analyst" in roles
}

obligations := {"sql": sql_obligations} if {
	allow
	tool == "query_db"
} else := {}

# ---------------------------------------------------------------- deny reasons

deny_reason := "unknown_tool" if {
	not tool in known_tools
} else := "secrets_never_via_chat" if {
	tool == "get_secret"
} else := "no_known_role" if {
	count(roles & {"analyst", "admin"}) == 0
} else := "path_not_allowed" if {
	tool == "read_file"
} else := "recipient_not_allowed" if {
	tool == "send_email"
	"admin" in roles
} else := "role_not_allowed"

# ---------------------------------------------------------------- flow control (ADR-0006)
# Applies on top of the matrix, to send_email only: the one tool that takes data out of
# the session. A call the matrix already denies keeps its matrix reason.

session_labels := {l | some l in input.session.labels}

flow_blocked if {
	tool == "send_email"
	"untrusted" in session_labels
	"confidential" in session_labels
}

needs_confirmation if {
	tool == "send_email"
	"untrusted" in session_labels
	not flow_blocked
	not input.confirmed == true
}

# ---------------------------------------------------------------- decision

decision := {"allow": false, "reason": "flow_confidential_after_untrusted", "obligations": {}, "confirm": false} if {
	allow
	flow_blocked
} else := {"allow": false, "reason": "confirmation_required", "obligations": {}, "confirm": true} if {
	allow
	needs_confirmation
} else := {"allow": true, "reason": concat(",", sort(grants)), "obligations": obligations, "confirm": false} if {
	allow
} else := {"allow": false, "reason": deny_reason, "obligations": {}, "confirm": false}
