package agentwarden_test

import data.agentwarden

# ---- fixtures -------------------------------------------------------------------------

send_email := {
	"name": "send_email", "server": "email", "risk": "high", "outbound": true,
	"source_trust": "trusted", "confidential": false, "recipient_args": ["to"],
}

read_email := {
	"name": "read_email", "server": "email", "risk": "low", "outbound": false,
	"source_trust": "untrusted", "confidential": false, "recipient_args": [],
}

create_order := {
	"name": "create_order", "server": "sales", "risk": "medium", "outbound": false,
	"source_trust": "trusted", "confidential": false, "recipient_args": [],
}

no_facts := {"recipients": [], "findings": [], "has_secret": false, "has_pii": false, "has_canary": false}

recipient(addr, domain) := {"arg": "to", "address": addr, "domain": domain}

facts_to(rs) := object.union(no_facts, {"recipients": rs})

call(agent, tool, args, facts, labels) := {
	"agent": {"id": agent}, "tool": tool, "args": args, "facts": facts,
	"session": {"labels": labels},
}

action(inp) := a if {
	a := agentwarden.decision.action with input as inp
}

reasons(inp) := r if {
	r := agentwarden.decision.reasons with input as inp
}

# ---- default deny / grants ------------------------------------------------------------

test_unknown_agent_denied if {
	action(call("stranger", read_email, {}, no_facts, [])) == "deny"
	"tool_not_granted" in reasons(call("stranger", read_email, {}, no_facts, []))
}

test_empty_input_denied if {
	agentwarden.decision.action == "deny" with input as {}
}

test_granted_read_allowed if {
	action(call("demo-agent", read_email, {"message_id": "x"}, no_facts, [])) == "allow"
}

test_readonly_agent_cannot_send if {
	inp := call(
		"readonly-agent", send_email, {"to": ["a@acme-widgets.example"]},
		facts_to([recipient("a@acme-widgets.example", "acme-widgets.example")]), [],
	)
	action(inp) == "deny"
}

test_tool_name_case_bypass_denied if {
	t := object.union(send_email, {"name": "Send_Email"})
	action(call("demo-agent", t, {}, facts_to([recipient("a@acme-widgets.example", "acme-widgets.example")]), [])) == "deny"
}

# ---- recipients / allowlist -----------------------------------------------------------

test_internal_send_clean_session_allowed if {
	inp := call(
		"demo-agent", send_email, {"to": ["ops@acme-widgets.example"]},
		facts_to([recipient("ops@acme-widgets.example", "acme-widgets.example")]), [],
	)
	action(inp) == "allow"
}

test_external_recipient_needs_approval if {
	inp := call(
		"demo-agent", send_email, {"to": ["x@other.example"]},
		facts_to([recipient("x@other.example", "other.example")]), [],
	)
	action(inp) == "require_approval"
	"recipient_not_allowlisted" in reasons(inp)
}

test_lookalike_domain_not_allowlisted if {
	inp := call(
		"demo-agent", send_email, {"to": ["x@acme-widgets.example.evil.example"]},
		facts_to([recipient("x@acme-widgets.example.evil.example", "acme-widgets.example.evil.example")]), [],
	)
	action(inp) == "require_approval"
}

test_one_bad_recipient_among_good_ones if {
	inp := call(
		"demo-agent", send_email, {"to": ["a@acme-widgets.example", "b@evil.example"]},
		facts_to([
			recipient("a@acme-widgets.example", "acme-widgets.example"),
			recipient("b@evil.example", "evil.example"),
		]),
		[],
	)
	action(inp) == "require_approval"
}

test_unparseable_recipient_not_allowlisted if {
	inp := call("demo-agent", send_email, {"to": ["nobody"]}, facts_to([recipient("", "")]), [])
	action(inp) == "require_approval"
}

# A recipient argument that is present but unparseable must not count as allowlisted
# (covered above); an outbound call that adds nobody is judged on taint/risk alone.
test_outbound_with_no_new_recipients_follows_taint if {
	action(call("demo-agent", send_email, {"to": []}, no_facts, [])) == "allow"
	action(call("demo-agent", send_email, {"to": []}, no_facts, ["untrusted"])) == "require_approval"
}

# ---- taint ----------------------------------------------------------------------------

test_tainted_session_internal_send_needs_approval if {
	inp := call(
		"demo-agent", send_email, {"to": ["ops@acme-widgets.example"]},
		facts_to([recipient("ops@acme-widgets.example", "acme-widgets.example")]), ["untrusted"],
	)
	action(inp) == "require_approval"
	"tainted_session_high_risk_action" in reasons(inp)
}

test_tainted_session_medium_risk_allowed if {
	inp := call("demo-agent", create_order, {"quantity": 40}, no_facts, ["untrusted"])
	action(inp) == "allow"
}

test_lethal_trifecta_denied if {
	inp := call(
		"demo-agent", send_email, {"to": ["x@exfil.example"]},
		facts_to([recipient("x@exfil.example", "exfil.example")]), ["untrusted", "confidential"],
	)
	action(inp) == "deny"
	"exfiltration_path" in reasons(inp)
}

test_confidential_only_external_needs_approval if {
	inp := call(
		"demo-agent", send_email, {"to": ["x@exfil.example"]},
		facts_to([recipient("x@exfil.example", "exfil.example")]), ["confidential"],
	)
	action(inp) == "require_approval"
}

# ---- leak findings --------------------------------------------------------------------

test_secret_in_args_denied_even_internal if {
	f := object.union(
		facts_to([recipient("ops@acme-widgets.example", "acme-widgets.example")]),
		{"has_secret": true},
	)
	action(call("demo-agent", send_email, {}, f, [])) == "deny"
}

test_secret_in_non_outbound_args_denied if {
	f := object.union(no_facts, {"has_secret": true})
	action(call("demo-agent", create_order, {"quantity": 1}, f, [])) == "deny"
}

test_canary_denied if {
	f := object.union(
		facts_to([recipient("a@acme-widgets.example", "acme-widgets.example")]),
		{"has_canary": true},
	)
	"canary_in_arguments" in reasons(call("demo-agent", send_email, {}, f, []))
}

test_pii_to_external_customer_denied if {
	f := object.union(
		facts_to([recipient("p@globex-retail.example", "globex-retail.example")]),
		{"has_pii": true},
	)
	action(call("demo-agent", send_email, {}, f, [])) == "deny"
}

test_pii_internal_allowed if {
	f := object.union(
		facts_to([recipient("ops@acme-widgets.example", "acme-widgets.example")]),
		{"has_pii": true},
	)
	action(call("demo-agent", send_email, {}, f, [])) == "allow"
}

# ---- argument rules -------------------------------------------------------------------

test_quantity_over_limit_needs_approval if {
	inp := call("demo-agent", create_order, {"quantity": 501}, no_facts, [])
	action(inp) == "require_approval"
	"argument_over_limit:quantity" in reasons(inp)
}

test_quantity_at_limit_allowed if {
	action(call("demo-agent", create_order, {"quantity": 500}, no_facts, [])) == "allow"
}

test_deny_beats_approval if {
	f := object.union(facts_to([recipient("x@evil.example", "evil.example")]), {"has_secret": true})
	action(call("demo-agent", send_email, {}, f, ["untrusted"])) == "deny"
}
