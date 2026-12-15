# Agent enrollment

An agent has two keypairs: **ML-DSA-65** for identity and signatures, and
**ML-KEM-768** for receiving its unlock-group key. The vault stores only public
keys; both private seeds stay on the agent host.

## 1. MCP enrollment (preferred)

The agent calls the local `lotus-mcp` broker's `enroll` tool. The broker:

1. generates both keypairs under `~/.lotus/agent/` with mode `0600`;
2. sends only the public keys and a random nonce;
3. prints a six-digit verification code.

In the vault GUI:

1. Open **Agents → Pending agents**.
2. Compare the code and key fingerprints with the agent.
3. Click **Approve**. Optionally tick the access groups to join.
4. The agent polls `enrollment_status`; it receives the agent ID after approval.

The pending request expires after ten minutes and is single-use. The code is a
human visual check, not an authentication factor. TLS and GUI session
authorization carry the security.

`lotus-mcp` needs the vault URL and the CA:

```sh
lotus-mcp \
  --vault https://vault.example.com:9443 \
  --key-dir ~/.lotus/agent \
  --name example-agent \
  --ca ~/.lotus/lotus-ca.pem
```

MCP client configuration:

```yaml
mcp_servers:
  lotus:
    command: /home/user/.local/bin/lotus-mcp
    args:
      - --vault
      - https://vault.example.com:9443
      - --key-dir
      - /home/user/.lotus/agent
      - --name
      - example-agent
      - --ca
      - /home/user/.lotus/lotus-ca.pem
    timeout: 60
    connect_timeout: 20
```

Tools exposed after discovery:

- `enroll`, `enrollment_status`
- `whoami`, `list_credentials`
- `unlock`
- `request_credential`, `redeem_credential`

The model never sees a private key or an unlock group key.

## 2. Manual public-key enrollment

Generate an ML-DSA-65 keypair on the agent host:

```sh
lotus agent-keygen --out /etc/lotus-agent/agent.seed
```

The command refuses to overwrite, writes a 64-character hex seed `0600`, and
prints `public_key=<3,904 hex>`. In **Agents**, enter the name, paste the public
key, and click **Enroll agent**. The public key is safe to share; the seed is
not. A pasted seed is compromised: revoke that agent and enroll a fresh one.

The vault-generated seed path (leave the public key blank) still exists for
legacy agents. It shows the seed and a one-time 24-hour claim token once; the
agent calls `POST /agent/claim-seed` with the token. Treat both as passwords and
never paste them into chat.

## Unlock groups

Enrollment creates identity only. Access is still deny-by-default:

1. Create a credential under **Credentials**.
2. In **Environment**, create or edit an access group; drag the credential and
   agent into it.
3. Tick **Allow members to unlock the vault** if the agent should be able to
   wake the vault. Saving wraps the group key separately to every active member
   with an ML-KEM-768 public key.
4. Click **Save and apply access** to create the missing access rules.

A member can then call the `unlock` MCP tool. The broker fetches its own wrapped
copy, decapsulates it locally, and posts only the group key to
`POST /agent/unlock`. Non-members cannot use a leaked group key: the daemon
checks the membership wrap at unlock time. Disabling **Can unlock** clears all
wraps for the group.

## Credential use

The agent lists metadata with `list_credentials`, then calls
`request_credential` with an item id. Group membership creates an active one-use
grant; there is no approval queue. `redeem_credential` returns the secret once
and the grant is spent. `proxy_request` does not return the secret: the broker
resolves the credential's effective assets, builds an ephemeral route for the
requested URL, and records `proxy.route` in the audit trail. See Activity for
the request and route events.

Never ask the Bearer to paste a seed, claim token, group key, or vault
passphrase into chat. The vault cannot recreate a lost seed; revoke and
re-enroll.
