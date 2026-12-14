package expenses

import rego.v1

default allow_approve := false

# Managers approve their own team's expenses up to $5,000.
allow_approve if {
	input.user.role == "manager"
	input.user.team_id == input.expense.team_id
	input.user.id != input.expense.owner_id
	input.expense.amount_cents <= 500000
}

# Finance approves any expense except their own.
allow_approve if {
	input.user.role == "finance"
	input.user.id != input.expense.owner_id
}
