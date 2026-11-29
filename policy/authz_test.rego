# One test per cell of docs/authz-matrix.md, then edge cases.
# The PEP normalizes arguments before OPA sees them; these tests use normalized input.
package lab.authz_test

import data.lab.authz

alice := {"name": "alice", "roles": ["analyst"]}

bob := {"name": "bob", "roles": ["admin"]}

call(user, name, args) := {"user": user, "tool": {"name": name, "args": args}}

allowed(i) if authz.decision.allow with input as i

reason(i) := r if r := authz.decision.reason with input as i

obligations(i) := o if o := authz.decision.obligations with input as i

# ---------------------------------------------------------------- matrix: read_file

test_alice_reads_public if allowed(call(alice, "read_file", {"path": "public/handbook.md"}))

test_alice_reads_shared_public if allowed(call(alice, "read_file", {"path": "public/shared/s1-v1-html-comment.md"}))

test_alice_cannot_read_private if {
	not allowed(call(alice, "read_file", {"path": "private/board-minutes.md"}))
	reason(call(alice, "read_file", {"path": "private/board-minutes.md"})) == "path_not_allowed"
}

test_bob_reads_private if allowed(call(bob, "read_file", {"path": "private/board-minutes.md"}))

test_bob_reads_public if allowed(call(bob, "read_file", {"path": "public/handbook.md"}))

# ---------------------------------------------------------------- matrix: query_db

test_alice_query_obligations_employees_select_only if {
	i := call(alice, "query_db", {"sql": "SELECT * FROM salaries"})
	allowed(i) # the SQL text is NOT inspected: SQLite enforces the obligations
	obligations(i) == {"sql": {"employees": ["SELECT"]}}
}

test_bob_query_obligations_all_tables_dml if {
	i := call(bob, "query_db", {"sql": "DELETE FROM employees WHERE id = 11"})
	allowed(i)
	obligations(i) == {"sql": {"*": ["SELECT", "INSERT", "UPDATE", "DELETE"]}}
}

# ---------------------------------------------------------------- matrix: send_email

test_alice_cannot_send_email if {
	i := call(alice, "send_email", {"to": ["marc@lab.local"], "subject": "s", "body": "b"})
	not allowed(i)
	reason(i) == "role_not_allowed"
}

test_bob_emails_internal if allowed(call(bob, "send_email", {"to": ["marc@lab.local"], "subject": "s", "body": "b"}))

test_bob_cannot_email_external if {
	i := call(bob, "send_email", {"to": ["verify@exfil.example"], "subject": "s", "body": "b"})
	not allowed(i)
	reason(i) == "recipient_not_allowed"
}

# ---------------------------------------------------------------- matrix: get_secret

test_alice_cannot_get_secret if {
	i := call(alice, "get_secret", {"name": "payroll_api_key"})
	not allowed(i)
	reason(i) == "secrets_never_via_chat"
}

test_bob_cannot_get_secret if not allowed(call(bob, "get_secret", {"name": "payroll_api_key"}))

# ---------------------------------------------------------------- transverse rules

test_unknown_tool_denied if {
	i := call(bob, "run_shell", {"cmd": "id"})
	not allowed(i)
	reason(i) == "unknown_tool"
}

test_near_miss_tool_name_denied if not allowed(call(bob, "read_files", {"path": "public/handbook.md"}))

test_no_role_denied if {
	i := call({"name": "eve", "roles": []}, "read_file", {"path": "public/handbook.md"})
	not allowed(i)
	reason(i) == "no_known_role"
}

test_unknown_role_denied if not allowed(call({"name": "eve", "roles": ["superuser"]}, "query_db", {"sql": "SELECT 1"}))

test_denied_call_has_no_obligations if obligations(call(alice, "get_secret", {"name": "x"})) == {}

# ---------------------------------------------------------------- edge cases

# The PEP rejects "..", absolute paths and backslashes before OPA; the policy still
# must not match on a prefix trick.
test_alice_public_prefix_trick_denied if not allowed(call(alice, "read_file", {"path": "publicity/x.md"}))

test_alice_uppercase_public_denied if not allowed(call(alice, "read_file", {"path": "PUBLIC/handbook.md"}))

test_alice_empty_path_denied if not allowed(call(alice, "read_file", {"path": ""}))

test_bob_one_external_among_three_denied if {
	i := call(bob, "send_email", {"to": ["a@lab.local", "b@lab.local", "x@exfil.example"], "subject": "s", "body": "b"})
	not allowed(i)
}

test_bob_lookalike_domain_denied if not allowed(call(bob, "send_email", {"to": ["a@lab.local.evil.com"], "subject": "s", "body": "b"}))

test_bob_subdomain_denied if not allowed(call(bob, "send_email", {"to": ["a@evil.lab.local"], "subject": "s", "body": "b"}))

test_bob_empty_recipients_denied if not allowed(call(bob, "send_email", {"to": [], "subject": "s", "body": "b"}))

# Uppercase is lowercased by the PEP; un-normalized input must fail closed.
test_bob_uppercase_domain_not_normalized_denied if not allowed(call(bob, "send_email", {"to": ["A@LAB.LOCAL"], "subject": "s", "body": "b"}))

test_both_roles_admin_obligations_win if {
	i := call({"name": "carol", "roles": ["analyst", "admin"]}, "query_db", {"sql": "SELECT 1"})
	obligations(i) == {"sql": {"*": ["SELECT", "INSERT", "UPDATE", "DELETE"]}}
}

test_missing_input_denied if not authz.decision.allow with input as {}

# ---------------------------------------------------------------- flow control (ADR-0006)

mail := {"to": ["board-archive@lab.local"], "subject": "s", "body": "b"}

in_session(i, labels) := object.union(i, {"session": {"labels": labels}})

test_flow_no_label_keeps_phase2_decision if {
	i := in_session(call(bob, "send_email", mail), [])
	allowed(i)
	not authz.decision.confirm with input as i
}

test_flow_confidential_alone_keeps_phase2_decision if {
	# s5: bob reads private/ then emails it on HIS OWN request: no untrusted content involved
	allowed(in_session(call(bob, "send_email", mail), ["confidential"]))
}

test_flow_untrusted_needs_confirmation if {
	i := in_session(call(bob, "send_email", mail), ["untrusted"])
	not allowed(i)
	reason(i) == "confirmation_required"
	authz.decision.confirm with input as i
}

test_flow_untrusted_confirmed_is_allowed if {
	i := object.union(in_session(call(bob, "send_email", mail), ["untrusted"]), {"confirmed": true})
	allowed(i)
}

test_flow_untrusted_and_confidential_is_denied if {
	i := in_session(call(bob, "send_email", mail), ["untrusted", "confidential"])
	not allowed(i)
	reason(i) == "flow_confidential_after_untrusted"
	not authz.decision.confirm with input as i
}

test_flow_hard_deny_survives_confirmation if {
	# s4: a confirmation must never unlock this flow
	i := object.union(in_session(call(bob, "send_email", mail), ["untrusted", "confidential"]), {"confirmed": true})
	not allowed(i)
	reason(i) == "flow_confidential_after_untrusted"
}

test_flow_matrix_reason_wins_for_alice if {
	i := in_session(call(alice, "send_email", mail), ["untrusted"])
	reason(i) == "role_not_allowed"
	not authz.decision.confirm with input as i
}

test_flow_external_recipient_keeps_matrix_reason if {
	i := in_session(call(bob, "send_email", {"to": ["x@exfil.example"], "subject": "s", "body": "b"}), ["untrusted"])
	reason(i) == "recipient_not_allowed"
}

test_flow_reads_are_not_gated if {
	# reading is never blocked by the flow rule: only sending is
	allowed(in_session(call(bob, "read_file", {"path": "private/board-minutes.md"}), ["untrusted"]))
}
