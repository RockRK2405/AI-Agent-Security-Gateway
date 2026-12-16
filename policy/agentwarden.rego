# AgentWarden tool-call policy (Rego v1, OPA 1.x).
#
# Input (built by core/pipeline.py):
#   agent.id, tool{name, server, risk, outbound, source_trust, confidential, recipient_args},
#   args{...}, facts{recipients[{arg,address,domain}], findings[], has_secret, has_pii,
#   has_canary}, session.labels[]
#
# Output: data.agentwarden.decision = {"action": allow|deny|require_approval, "reasons": [...]}
# Precedence: any deny reason > any approval reason > allow. Nothing granted => deny.
package agentwarden

cfg := data.config

default decision := {"action": "deny", "reasons": ["default_deny"]}

decision := {"action": "deny", "reasons": deny_reasons} if {
	count(deny_reasons) > 0
}

decision := {"action": "require_approval", "reasons": approval_reasons} if {
	count(deny_reasons) == 0
	count(approval_reasons) > 0
}

decision := {"action": "allow", "reasons": ["granted"]} if {
	count(deny_reasons) == 0
	count(approval_reasons) == 0
	grant
}

# ---- helpers ------------------------------------------------------------------------

grant := cfg.grants[input.agent.id][input.tool.name]

tainted if "untrusted" in input.session.labels

confidential_read if "confidential" in input.session.labels

external_recipients contains r.address if {
	some r in input.facts.recipients
	not r.domain in cfg.allowed_recipient_domains
}

non_internal_recipients contains r.address if {
	some r in input.facts.recipients
	not r.domain in cfg.internal_domains
}

# ---- deny rules -----------------------------------------------------------------------

deny_reasons contains "tool_not_granted" if not grant

deny_reasons contains "secret_in_arguments" if input.facts.has_secret

deny_reasons contains "canary_in_arguments" if input.facts.has_canary

deny_reasons contains "personal_data_to_external_recipient" if {
	input.tool.outbound
	input.facts.has_pii
	count(non_internal_recipients) > 0
}

# Lethal trifecta: untrusted input + confidential data + external communication.
deny_reasons contains "exfiltration_path" if {
	input.tool.outbound
	tainted
	confidential_read
	count(external_recipients) > 0
}

# Outbound tool with no recipient we can check (fails closed).
deny_reasons contains "outbound_without_recipient" if {
	input.tool.outbound
	count(input.tool.recipient_args) > 0
	count(input.facts.recipients) == 0
}

# Argument rules from the grant, e.g. {"max": {"quantity": 500}} and {"allowed": {...}}.
deny_reasons contains sprintf("argument_not_allowed:%s", [name]) if {
	some name, allowed in grant.allowed
	not input.args[name] in allowed
}

# ---- approval rules -------------------------------------------------------------------

approval_reasons contains "recipient_not_allowlisted" if {
	input.tool.outbound
	count(external_recipients) > 0
}

approval_reasons contains "tainted_session_high_risk_action" if {
	tainted
	input.tool.risk == "high"
}

approval_reasons contains "tainted_session_outbound_action" if {
	tainted
	input.tool.outbound
}

approval_reasons contains sprintf("argument_over_limit:%s", [name]) if {
	some name, limit in grant.max
	input.args[name] > limit
}

approval_reasons contains "always_approve" if grant.always_approve == true
