# Archived: agent plaintext reveal

Agent-facing plaintext reveal was removed in **0.19.0**. The implementation before removal is
preserved at tag:

```text
archive/plaintext-reveal-0.18.10
```

That tag contains the last 0.18.x code with `AgentAccessMode::Plaintext`,
`GroupAccessMode::Plaintext`, `Policy.allow_redeem`, `UseMode::Redeem`, `/agent/redeem`, and the
MCP `request_credential` / `redeem_credential` tools.

The current design has no agent-facing path that returns a credential secret. Agents use
`ssh_exec` or `proxy_request`; the admin GUI may still reveal an item for vault management.
Legacy access-mode values `plaintext` normalize to `brokered`, and legacy encrypted policy bodies
containing `allow_redeem` remain readable while the field is ignored.

Do not reintroduce the removed surface without an explicit operator decision and a new threat
model review.
