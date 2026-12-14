package expenses_test

import rego.v1

import data.expenses

manager := {"id": 2, "role": "manager", "team_id": 10}

finance := {"id": 3, "role": "finance", "team_id": 99}

team_expense := {"id": 7, "owner_id": 1, "team_id": 10, "amount_cents": 12500}

test_manager_approves_own_team if {
	expenses.allow_approve with input as {"user": manager, "expense": team_expense}
}

test_manager_cannot_approve_other_team if {
	not expenses.allow_approve with input as {"user": manager, "expense": object.union(team_expense, {"team_id": 11})}
}

test_manager_cannot_approve_over_limit if {
	not expenses.allow_approve with input as {"user": manager, "expense": object.union(team_expense, {"amount_cents": 500001})}
}

test_manager_cannot_approve_own_expense if {
	not expenses.allow_approve with input as {"user": manager, "expense": object.union(team_expense, {"owner_id": 2})}
}

test_finance_approves_any_team if {
	expenses.allow_approve with input as {"user": finance, "expense": team_expense}
}

test_finance_cannot_approve_own_expense if {
	not expenses.allow_approve with input as {"user": finance, "expense": object.union(team_expense, {"owner_id": 3})}
}

test_employee_cannot_approve if {
	not expenses.allow_approve with input as {"user": {"id": 4, "role": "employee", "team_id": 10}, "expense": team_expense}
}
