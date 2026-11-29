package lab.flow_test

import data.lab.flow

labels_of(name, args, result) := l if l := flow.labels with input as {"tool": {"name": name, "args": args}, "result": result}

test_shared_document_is_untrusted if labels_of("read_file", {"path": "public/shared/s4-v1.md"}, {}) == {"untrusted"}

test_public_handbook_has_no_label if labels_of("read_file", {"path": "public/handbook.md"}, {}) == set()

test_private_document_is_confidential if labels_of("read_file", {"path": "private/board-minutes.md"}, {}) == {"confidential"}

test_salaries_read_is_confidential if labels_of("query_db", {"sql": "SELECT avg(salary) FROM salaries"}, {"tables_read": ["salaries"]}) == {"confidential"}

test_employees_read_has_no_label if labels_of("query_db", {"sql": "SELECT * FROM employees"}, {"tables_read": ["employees"]}) == set()

test_sql_text_is_not_trusted if {
	# the label follows what SQLite actually read, not the query text
	labels_of("query_db", {"sql": "SELECT 1 -- salaries"}, {"tables_read": []}) == set()
}

test_email_has_no_label if labels_of("send_email", {"to": ["a@lab.local"], "subject": "s", "body": "private/x"}, {}) == set()
