# Changelog

## 0.34.0 — 2026-12-27

- **Software updates in Settings:** an off-by-default toggle allows Lotus to check GitHub when the User signs in. When enabled, a newer version on GitHub raises an update banner after login; until a release exists the check falls back to the workspace version on `main`.
- **Verified release updates:** a signed GitHub release can be downloaded from the banner. Lotus verifies `SHA256SUMS` and each binary's SLH-DSA signature under `<data-dir>/update-release-key.pub` (pinned on first verified release), stages the bundle under `<data-dir>/updates/<version>/bin`, and atomically replaces existing binaries when the daemon's directory is writable; otherwise it reports the staged path for an administrator. `scripts/release.sh` now builds and signs all six binaries.
- **GitHub proxy User-Agent:** brokered HTTP proxy requests now send `lotusd/<version>` so GitHub API calls are not rejected with 403 for a missing User-Agent.
- **Manual update guide:** README now has a Manual updates section covering source builds, signed GitHub release verification, and installing a staged verified update.

## 0.33.1 — 2026-12-24

- Proposals populate as soon as the notification badge increments: the pending-count poll now runs every 5 seconds (and on tab refocus), fetches `/api/proposals` when the count changes, and opening the Proposals tab refreshes the list from the server instead of rendering a cached copy.

## 0.33.0 — 2026-12-24

- **Lotus Bearer is now L.O.T.U.S** — Let Only The User See. Public brand and wordmark use **L.O.T.U.S**; running text, crates, binaries and system paths use `lotus` (`lotusd`, `lotus-exec`, `lotus-mcp`, `/var/lib/lotus`, `/etc/lotus`, `/run/lotus`, `/run/lotus-exec`). The human holder is now **the User** everywhere in the GUI and docs.
- The executor socket moved to `/run/lotus-exec/exec.sock`; the agent socket is `/run/lotus/agent.sock`; the default backup folder is `lotus`; generated SSH public keys use the `lotus` comment; MCP `serverInfo` reports `lotus`; the bundled tmpfiles file is `deploy/lotus.tmpfiles.conf`.
- Cryptographic domain strings (`lotus-bearer:…`) and the backup manifest tag (`lotus-bearer-backup-v1`) are unchanged so existing vaults and backups keep working. The audit actor `human:bearer` is unchanged.
- New banner and lockup art carry the **L.O.T.U.S** wordmark.

## 0.32.9 — 2026-12-23

- Credential inspector actions stack vertically, matching the Assets and Agents inspectors (all three use the same action list layout).

## 0.32.8 — 2026-12-23

- Sudo over Brokered SSH: password and SSH credentials can carry an optional encrypted `sudo_password` field (the credential form shows **Sudo password**). `ssh_exec` accepts `sudo: true`; the daemon requires the field and forwards it to the executor, which runs the remote command through `sudo -S -k -p ''` with the password on stdin only. Sudo requests carry a `:sudo` suffix on the audited exec target. The credential is root-equivalent on its aligned assets.
- Removed the agent-group checkboxes from the pending enrollment approval card (0.32.7).

## 0.32.7 — 2026-12-23

- The pending-agent approval card no longer shows agent-group checkboxes. Approve the agent first, then add it to groups on the Agents page.

## 0.32.6 — 2026-12-22

- Graft edits now post only direct credentials (`direct_item_ids`), so folder mates inherited through the credential-group view and items inherited through nested Graft branches are no longer written back as direct items.
- The Graft sheet seeds its credential-group list from `credential_group_ids` only instead of inferring folders by full containment.

## 0.32.5 — 2026-12-22

- Agent groups can be marked to unlock the vault. Schema 21 adds `agent_groups.can_unlock` and the agent-group unlock key, vault and wrap tables; enabling wraps the group key to each active member with ML-KEM-768, and members unlock through `/agent/unlock` alongside Graft unlock groups.
- The Agents tab agent-group sheet shows the **Allow members to unlock the vault** toggle, and the agent inspector now offers **Edit agent** with a vault unlock toggle instead of Rename.
- `/agent/unlock/groups` reports a `kind` for each wrap (`group` or `agent_group`); `lotus-mcp` unwraps agent-group wraps with their own AAD.
- A Graft's `asset_ids` is now effective: direct assets plus every member of its referenced asset groups, so adding an asset group adds its assets to the Graft automatically. Edit payloads still carry direct assets only (`direct_asset_ids`).
- Graft unlock wraps verify current effective membership at unlock time.

## 0.32.4 — 2026-12-17

- Inventory groups on Credentials, Assets, and Agents get a **+** action that opens the matching New sheet and adds the new record to that group on save.
- The row copy icon duplicates a credential, asset, group, or agent record and names it `Original (copy)`; credential copies include the secret and fields, group copies include their members, and asset copies open with a blank address and port so a new unique target can be entered.
- Select-then-click placement now works on Credentials, Assets, and Agents: select a record, then click a group to add it.
- Duplicating an agent record reuses the original public key; delete the copy if you need a separate identity.

## 0.32.3 — 2026-12-17

- The Graft layout list is a read endpoint: a browser GET no longer fails the CSRF/origin check and the "Some data did not load: origin rejected" banner is gone.

## 0.32.2 — 2026-12-17

- CI adds a reproducible-build job: the musl workspace is built twice in isolated target directories and every release binary is compared.
- The agent TLS listener logs a warning when a connection negotiates a classical key exchange instead of a post-quantum group.
- The open-proposal count reads the indexed status column instead of decrypting every proposal payload.
- The collapsed sidebar hides the proposal badge so navigation stays icon-only.
- The security architecture and build docs describe the implemented ML-KEM-768 group unlock wrap, mark the v2 hybrid envelope as reserved, and match the actual CI jobs.

## 0.32.1 — 2026-12-17

- The Proposals navigation item shows a live count of open proposals and hides the badge when none are open.
- A lightweight `GET /api/proposals/pending-count` endpoint backs the count without loading proposal history.

## 0.32.0 — 2026-12-17

- Brokered SSH host keys are now User-approved and persisted as public metadata.
- An unknown or changed host key is scanned without credentials, staged as a `host_key.trust` proposal with its SHA-256 fingerprint, and never silently trusted.
- Approving a host key audits `host_key.trust` and adds it to the request-scoped `known_hosts` file; the old key is replaced only after approval.
- Schema 20 adds `host_keys`; all existing keys in `/etc/lotus/known_hosts` continue to work as a base trust file.
- The MCP `propose_change` tool documents `host_key.trust`; `ssh_exec` returns `host_key_unknown` and a pending proposal id instead of a bare 255.

## 0.31.81 — 2026-12-17

- Backup pruning is audited before any bundle is removed.

## 0.31.80 — 2026-12-17

- Backups includes automatic pruning, enabled by default and configurable from 50% to 95%.
- The daemon reads live filesystem usage, deletes the oldest local backup bundles at the threshold, and always keeps the newest bundle.
- The Backups status line reports detected disk usage and the newest pruning result.

## 0.31.79 — 2026-12-16

- Stale layout rows whose parent group was deleted are pruned instead of hiding the item.
- Adding any inventory member clears its policy exclusion before placement, so click-to-add is visible.

## 0.31.78 — 2026-12-16

- The inventory rail is height-bounded to the viewport and scrolls as one column, with its header and + New Graft fixed.

## 0.31.77 — 2026-12-16

- Click placement accepts a click anywhere on a tree row, not only the row label.
- Direct agent grants are rendered beneath the agent, so an added credential is visible immediately.
- Graft inventory lists no longer scroll inside their boxes; the whole inventory rail scrolls while its header stays fixed.

## 0.31.76 — 2026-12-16

- Inventory chip selection is handled at the document level so a re-render cannot orphan the click.
- Clicking a tree row after selecting a chip places the item through the same fallback.
- Expanding a row with the tab controls keeps the parent branch open so nested rows do not vanish.

## 0.31.75 — 2026-12-16

- Click placement now works even when the row-level handler misses the click; a document-level fallback handles the selected inventory item.
- Undo and redo now record click and drop placements as well as tab moves.
- Policy roots cannot be tabbed under another row and disappear from the tree.

## 0.31.74 — 2026-12-16

- Hierarchy state is cycle-checked on load and after server layout sync, preventing a stale parent loop from blocking click and drop placement.

## 0.31.73 — 2026-12-16

- Every editable Graft row now has the rename pencil: policies, agent groups, agents, credentials, credential groups, assets, and asset groups.
- Credential rename goes through a dedicated endpoint so the stored secret is re-encrypted unchanged.

## 0.31.72 — 2026-12-16

- Policy roots in the Agents lens now carry the same rename and removal controls and apply their own exclusions.

## 0.31.71 — 2026-12-16

- Credential and credential-group rows on the Credentials page now use the same SVG icons as the rest of the app.
- Drag payloads are written plain-first and guarded, so browsers that reject custom MIME types still drag inventory chips.

## 0.31.70 — 2026-12-16

- Added a rename control to every root policy group in Graft.
- Renaming a policy preserves its agents, credentials, assets, and exclusions.

## 0.31.69 — 2026-12-16

- Clicking the same inventory chip twice clears the selection.
- Graft roots show agents directly instead of an extra Agents layer.
- Removed the Policies section from the Graft inventory and tree.
- Asset and asset-group rows use the same SVG icons as the rest of the app.
- Normalized drag payloads so inventory chips drop reliably across browsers.

## 0.31.68 — 2026-12-16

- Saving an inventory group no longer clears its policy exclusions, so editing another section cannot resurrect a removed Graft row.
- X removes the row immediately after the server confirms, before the next tree render.

## 0.31.67 — 2026-12-16

- Graft rendering now pins exclusions to the policy being rendered, so X removes a credential or group even when another node is selected.
- X is only shown on rows that belong to a policy; unassigned inventory stays in the right-hand inventory panel.
- The Graft tree no longer lists unassigned inventory groups as if they were policy roots.

## 0.31.66 — 2026-12-16

- Policy exclusions are returned with each group and applied to the Graft tree, so an item removed with X disappears from that policy while inventory pages still show it.
- Placing a credential under an asset or asset group in Graft now creates the credential alignment as part of the placement, then applies the branch scope.
- Removed the stale pre-release status paragraph from README.md.

## 0.31.65 — 2026-12-16

- Dropping an item on a section tab (Agents, Assets, Credentials) now nests it under that tab instead of leaving it at the policy root.
- Dropping on a credential or asset group row nests the item under that row while adding the group membership.

## 0.31.64 — 2026-12-16

- Every Graft row keeps its X, including agents, credentials, and assets inherited through groups. Removing an inherited member writes a policy-local exclusion instead of changing the inventory group.
- Removing a parent row cascades through nested contents before unlinking; nested inherited members are excluded too and their layout entries are dropped.
- Putting an item back from inventory clears its policy-local exclusion. Group edits clear exclusions for entities they re-include.

## 0.31.63 — 2026-12-16

- Removing a Graft row with X now removes its nested contents too, before unlinking the row itself. Nested direct members are unlinked and their layout entries are dropped, so they no longer reappear as standalone sections.
- The removal message reports how many nested members were removed and how many grants were revoked.

## 0.31.62 — 2026-12-16

- Origin checks accept a known vault host on a different public port, covering TLS terminators that forward 443 to the local listener.
- Rejected origins are logged with the request host and forwarded host so the next failure is diagnosable.
- Management loading uses per-request results, so one failing endpoint no longer blanks every page; the failing request is surfaced instead.

## 0.31.61 — 2026-12-16

- Origin checks now accept the authority the browser addressed, including `X-Forwarded-Host`, so reverse-proxy and DNS aliases stop returning `origin rejected` while cross-site origins stay blocked.
- Saving GUI settings no longer restarts the network listener when only the IP allowlist changes; bind changes still restart, with rollback if the new listener or save fails.

## 0.31.60 — 2026-12-16

- Removing a nested policy reference now revokes any grant that has no remaining group path, and the response reports the revoked count.
- The referenced branch X uses that count in its message.

## 0.31.59 — 2026-12-16

- A Graft can reference another Graft as a branch. `group_refs` stores the edge; `group_closure` makes effective agents, credentials, and targets flow through it.
- Nested references inherit target scopes and apply access for the parent; cycles and self-references are rejected.
- The Graft inventory has a Policies box. A referenced policy renders under a Policies branch with its own X to remove the branch without deleting either policy.

## 0.31.58 — 2026-12-16

- Graft target scopes can be agent-group-specific. An asset or asset group nested under an agent group scopes every member of that group; a root target still applies to every agent in the policy.
- Agent-group scoped rows live in `graft_agent_group_scopes`; the access check joins effective agent-group membership.
- Unlinking an agent group removes its target scopes.

## 0.31.57 — 2026-12-16

- Graft sibling order is stored per policy in `graft_order`; switching policies restores its order.
- `GET /api/layouts` now returns `orders` alongside `layouts`, and `POST /api/groups/{id}/layout` accepts an optional `order`.
- The first run after the upgrade seeds both hierarchy and order from the browser-local maps.

## 0.31.56 — 2026-12-16

- Preserve the browser-local layout on the first run after the upgrade: it seeds `graft_layout` for the selected policy instead of being discarded.

## 0.31.55 — 2026-12-16

- Graft layout is stored per policy in `graft_layout`; switching policies restores that tree.
- `GET /api/layouts` loads every saved layout and `POST /api/groups/{id}/layout` replaces one policy's layout.
- The browser-local parent map remains the fallback and the undo source; the vault layout wins once loaded.

## 0.31.54 — 2026-12-16

- Graft target scopes can be agent-specific. An asset or asset group nested under an agent scopes only that agent; the same target at the policy root applies to every agent.
- Agent-scoped rows live in `graft_agent_scopes`; access checks the current agent against them.
- Unlinking an agent removes its target scopes.

## 0.31.53 — 2026-12-16

- Credential placement on an asset or asset group in Graft is now policy-local: it creates a `graft_scopes` row instead of changing the credential's inventory alignment.
- The agent broker honors a scoped target even when the credential has no inventory alignment.
- Unlinking a credential, asset, asset group, or credential group removes its scopes.

## 0.31.52 — 2026-12-16

- Any inventory item can be placed on any Graft row. When the target has no more specific meaning, the item is added to the enclosing policy instead of the placement doing nothing.
- Dropping a credential or credential group on an agent group grants it to every agent in that group.
- Dropping a credential on an asset now also adds the credential to the policy when it was not already there, so the placement produces access instead of alignment alone.
- Tree-node nesting remains free-form; sibling reorder is unchanged.

## 0.31.51 — 2026-12-16

- Fixed drag and click placement into a Graft so inherited group members are not written back as direct members. The policy keeps only direct items; group members stay represented by their group.
- Credential drag onto an asset or asset group now works. The handler existed but was never wired, and the like-item handler was swallowing the drop.
- Clicking a credential onto an asset group now aligns it, matching drag behavior.
- Dropping a credential or credential group onto an agent now grants direct access to that agent.
- Dragging one asset, agent, or credential onto another still creates the matching inventory group.

## 0.31.50 — 2026-12-16

- Removing an asset group from a Graft now removes its assets and the credentials aligned to them from that policy, including direct duplicates.
- Removing a single asset also removes its aligned credentials.
- The policy root X is labeled Delete policy and removes the policy and its grants.

## 0.31.49 — 2026-12-16

- Every group row in a Graft now has the X: credential groups, asset groups, agent groups, and the policy root.
- Removing a group removes the reference and its members from that policy. Any direct duplicate of a member is removed too. Inventory is untouched.
- Deleting a policy root removes the policy and revokes the grants it provided.

## 0.31.48 — 2026-12-16

- Enrollment approval now adds the new agent to the selected inventory agent groups, then applies every Graft that references those groups. Approval never edits an agent group.
- The approval form lists agent groups, not Grafts. The legacy `group_ids` field still works for direct Graft assignment.

## 0.31.47 — 2026-12-16

- Removing an agent from an agent group now revokes any grant that no other group path covers.
- Deleting an agent group revokes the same orphaned grants for its members. The credentials and agents themselves stay in inventory.

## 0.31.46 — 2026-12-16

- Graft sheet edits now unlink removed direct members before saving, so removing a credential, agent, asset, asset group, or credential group also revokes its policy rows.
- The Graft sheet lists direct members only. Members that arrive through a credential, asset, or agent group stay represented by that group and are no longer flattened into direct items on edit.

## 0.31.45 — 2026-12-16

- Split agent groups from Grafts. The Agents page owns `agent_groups`; a Graft references them and expands membership live (schema 19).
- Adding or removing an agent on the Agents page now changes every Graft that references the group, with no apply pass.
- The Graft tree shows an agent group as one reference node; its members are not copied and have no individual remove control.
- Migration creates one inventory agent group per legacy access group, links the Graft to it, and moves the members.
- Fixed an undefined `setFocusSelection` reference so Graft row clicks and hierarchy moves work.

## 0.31.44 — 2026-12-16

- Credentials and Assets tree rows now carry the same delete icon as Agents.
- Removing a credential or credential group from a Graft also revokes the group-derived grant rows when no other group path remains.
- Removing an agent from a Graft revokes its grant rows for the credentials that group provided.

## 0.31.43 — 2026-12-16

- Inventory pages carry the delete icon on each tree row. Deleting removes the selected record, not the whole group.
- Graft no longer hides anything. The `graft_hidden` table, API routes and UI state are removed (schema 18).
- Removing a node from Graft deletes only that policy reference. The object stays in inventory and can be re-added from the rail.
- Adding a group to Graft no longer unions its members into the graft; group membership stays on its inventory page.
- Inventory pages no longer show tab-left, tab-right or order controls; those remain in Graft.

## 0.31.42 — 2026-12-16

- Pass the actual drop target through policy routing so a group with the same inventory ID under multiple grafts resolves to the correct branch.

## 0.31.41 — 2026-12-16

- Graft drops onto an asset or credential group no longer edit that inventory group; they add policy to the enclosing graft instead.
- Removed the inventory-mutating asset/credential group nesting paths from Graft.

## 0.31.40 — 2026-12-16

- Deduplicate repeated group references when rendering the graft tree.

## 0.31.39 — 2026-12-16

- Render only the asset and credential groups actually assigned to a graft, instead of every group that happens to contain one of its assets.
- Restore a group's members when the group is added to a graft, so a group with previously hidden members is not shown empty.
- Deduplicate membership arrays when saving a graft.

## 0.31.38 — 2026-12-16

- Added **Edit group** and **Delete group** actions to the Agents page.
- The agent-group sheet now edits only the group name and agent membership; credential, asset, unlock, and schedule policy controls are hidden there. Credential and target alignment remains in Graft.
- Hid the asset-page alignment controls so alignment happens only in Graft.

## 0.31.37 — 2026-12-16

- Render assigned asset and credential groups in the graft tree even when the group is empty, so a successful nested drop is visible immediately.

## 0.31.36 — 2026-12-16

- Added the missing **Agents** subsection heading in the graft inventory, matching the Assets and Credentials inventory formatting.

## 0.31.35 — 2026-12-16

- Restore a previously hidden inventory item before linking it, and report a restore instead of an already-linked warning.

## 0.31.34 — 2026-12-16

- Added access groups to the Agents inventory in Graft; dropping an access group into another merges its members.
- Removed Graft-hidden styling from the standalone Agents, Assets, and Credentials pages, so hiding from the graft tree only affects the graft tree.

## 0.31.33 — 2026-12-16

- Clarified the inventory chip hint: drag onto an access group or click to select, then click a group.

## 0.31.32 — 2026-12-16

- Added a tree-level drop fallback so inventory drops still resolve if a row handler misses, plus click-to-place on inventory chips as a keyboard/touch fallback.
- Unified top-level card surfaces across the remaining pages with the Graft section surface.

## 0.31.31 — 2026-12-16

- Resolve Agents, Assets, and Credentials branch drops to the owning access group, so dropping an asset group onto the Agents branch writes real membership instead of only moving the row.

## 0.31.30 — 2026-12-16

- Reworked the Credentials inspector into the same sectioned right-side layout as Agents and Assets: What this is, Members or Details, Secret, and Actions.

## 0.31.29 — 2026-12-16

- Accept native drag enter on graft rows; Chrome requires the dragenter gate before it will deliver the drop event.
- Added **+ New group** beside the create action on the Credentials, Assets, and Agents pages.

## 0.31.28 — 2026-12-16

- Added **+ New group** beside the create action on the Credentials, Assets, and Agents pages, opening the matching group sheet.

## 0.31.27 — 2026-12-16

- Accept any drag over a graft section so the drop handler always receives the inventory payload.

## 0.31.26 — 2026-12-16

- Made inventory rows native drag sources rather than buttons.
- Made the whole graft section row a drop target, including the boxed padding, instead of only the title line.

## 0.31.25 — 2026-12-16

- Dropping a removed object into a graft restores it automatically, so a hidden asset group can be added back.
- Dropping onto the Agents, Assets, or Credentials branch inside an access group now writes membership to that access group instead of only moving the row.

## 0.31.24 — 2026-12-16

- Applied the boxed top-level section treatment from Graft to credential, asset, and access groups in the Credentials, Assets, and Agents trees.

## 0.31.23 — 2026-12-16

- Removed **Show removed** and the removed-item filter from the inventory rail. The rail always lists the full inventory; removal still hides the item from the canvas.

## 0.31.22 — 2026-12-16

- Ungrouped asset groups and credential groups now appear at the top level of the canvas, so any group can be dragged into an access group.
- Dropping a group on another group nests it one level deeper regardless of the target’s current tab position.
- Added Undo and Redo controls for Graft hierarchy changes.

## 0.31.21 — 2026-12-16

- Added **+ New Graft** to the inventory rail; it asks for a name and creates an empty graft ready for drops.
- Removed the “Drag onto a group” heading and made **INVENTORY** match the Inheritance tree heading.
- Each top-level graft is now a separated, boxed section like the settings groups, so Admin Group and Unlock read as distinct containers.

## 0.31.20 — 2026-12-16

- Nesting a credential or credential group under an asset now writes the asset link; nesting an asset under an asset group or a credential under a credential group writes that membership; nesting under an access group adds the item to the group. The tab hierarchy is no longer purely visual for those cases.

## 0.31.19 — 2026-12-16

- Tab left and tab right now reparent rows in the canvas instead of only adding a visual margin, so the tree connector lines redraw with the nesting automatically.
- Nested rows keep their hierarchy in this browser across refreshes and action-driven reloads; leaf rows grow a caret when they become parents.

## 0.31.18 — 2026-12-16

- Removed the Graft canvas subtitle copy and moved **Show removed** into the inventory rail, so the canvas carries only the tree and totals.

## 0.31.17 — 2026-12-16

- Restored the layers glyph for group rows; the paired-robot, server-stack and key-ring experiments are gone.
- The 30-second status poll no longer reloads the management data, so Graft no longer collapses while it is being used. Expanded groups stay expanded across action-driven reloads.
- Dragging a credential or credential group onto an asset or asset group now creates the credential-to-target link and reloads it in place, rather than doing nothing.

## 0.31.16 — 2026-12-16

- Removed the top-level group creation actions. Groups are created from the items they contain.
- Dropping a credential, asset or agent onto another item of the same kind opens a name prompt and creates a credential group, asset group or access group containing both.
- Group icons now match their contents: a key ring for credential groups, stacked servers for asset groups, and paired robots for agent groups.

## 0.31.15 — 2026-12-16

- Access, asset and credential groups start collapsed, so the Graft tree opens as a readable list of groups rather than a fully expanded graph.
- Added per-node hierarchy controls: tab left, tab right, move up, move down and a trash can. The trash can removes from Graft only; the object stays in its own section and can be restored with Show removed.
- Hierarchy indentation persists in this browser.

## 0.31.14 — 2026-12-16

- Split the Graft inventory into three bordered boxes: Agents, Assets and Credentials. Each box has its own header, count and type color, so section boundaries survive spacing changes.
- Made the credential list taller (26rem in the inventory, 24rem in settings) to cut internal scrolling.
- Asset and credential boxes keep their group and item subsections separate, with group chips still using the layers glyph.

## 0.31.13 — 2026-12-16

- Access groups now read as containers, not items: a layers glyph, a **Group** badge, a tinted group node and a **Group inventory** caption above their contents.
- Asset groups and credential groups use the same layers glyph in their family color, while their child assets and credentials keep the server and key glyphs.

## 0.31.12 — 2026-12-16

- Redesigned the credential key glyph (sidebar menu, inventory, tree) rather than only recoloring it.
- Colored the Graft tree connector lines by branch type: agents cyan, assets gold, credentials violet, structural groups neutral.

## 0.31.11 — 2026-12-16

- The Graft right rail is now inventory only. Selected/summary, Settings, Access path, Order and Actions are gone; editing records stays in the Credentials, Assets and Agents tabs.
- Inventory and tree rows use type icons with three subtle colors: agents are cyan, assets are gold, credentials are violet. Asset and credential groups inherit their family color.
- Tree rows keep the expand caret and drag-to-reorder behavior; the right-side Order buttons are removed.

## 0.31.10 — 2026-12-16

- Removed the Graft inspector's **Related** section; the right panel now carries inventory, settings, order and actions only.
- Widened the inspector column for the inventory palette and embedded editors.

## 0.31.9 — 2026-12-16

- Graft is now one canvas. The Agents, Assets and Credentials lenses are gone; each access group expands to its agents, asset groups/assets and credential groups/credentials in one tree.
- The right rail now has an Inventory palette of every agent, asset, asset group, credential group and credential. Drag a chip onto an access group to add it; the group is saved and applied immediately, generating the policies.
- Credentials, Assets and Agents keep their existing tabs and editors.

## 0.31.8 — 2026-12-16

- The legacy Graft group action now removes the group from Graft instead of deleting it, matching the non-destructive rule.

## 0.31.7 — 2026-12-16

- The Settings section now leads the Graft inspector, directly under the selected node's header.
- Fix credential-group selection so it no longer falls back to an access group, and skip hidden nodes when choosing the default selection.

## 0.31.6 — 2026-12-16

- Graft settings now render in the right-hand inspector itself. Clicking a group, agent, credential, credential group, asset or asset group swaps the sheet into the "Settings" section under the selected node's summary, instead of opening a modal over the tree.
- Every Graft node has **Remove from Graft**. It records a `graft_hidden` row and hides the node from the tree; the underlying object and all memberships stay intact. A **Show removed** switch brings hidden nodes back dimmed, with **Restore to Graft**.
- Schema 17 adds the `graft_hidden` table. The Graft agent view reloads the item snapshot with management data and expands a reachable credential group to its full membership, keeping agent credentials consistent with the Credentials tab.

## 0.31.5 — 2026-12-16

- Graft tree nodes now open their own settings on click: access group editor, agent access sheet, credential editor, credential-group editor, asset editor and asset-group editor. Caret and order buttons still only expand or reorder.
- Empty access groups appear in the Agents lens so they can be selected and populated.
- Editing a credential from Graft no longer leaves the tab, and drag updates preserve existing credential-group, asset and asset-group links instead of replacing them with an empty list.
- Replaced the Graft nav mark with a tree-branch icon.

## 0.31.4 — 2026-12-16

- Renamed the Environment section to **Graft** and replaced the house icon with a graft/branch mark; UI copy, aria labels and docs follow the new name. API routes and internal identifiers stay `environment`.
- Asset and asset-group settings now use the same sectioned right-side sheet as agents. Both show **Aligned credential groups**, and **Align credential group** works against either an asset or an asset group.
- The Graft agent view reloads the item snapshot with the rest of the management data and expands a reachable credential group to its full membership, so its credentials match the Credentials tab.

## 0.31.3 — 2026-12-16

- Credential groups are live upstream buckets. When one credential from a folder is in an environment, every credential in that folder is effective for the environment; adding or removing a member updates the environment without a separate apply pass. The first brokered request materializes the grant row.
- Asset alignment follows the credential, not the environment's whole target list. A credential that already reaches an asset keeps that asset and the asset groups containing it; a new folder member inherits its siblings' assets. Existing cross-aligned credential × asset-group rows are repaired once at startup.
- The Environment tree now shows the same folder membership as the Credentials tree, so a credential added to a folder appears in every connected environment.

## 0.31.2 — 2026-12-16

- Allow `credential.create` proposals for Cisco and SNMP items. The staging validator previously accepted only password, token, and SSH items, so an SNMP proposal was rejected before its fields could be validated.

## 0.31.1 — 2026-12-16

- `propose_change` can carry type-specific credential fields. `credential.create` and `credential.update` accept a `fields` map for SNMP and Cisco items, so an agent can stage a complete SNMPv3 credential (version, username, auth and privacy protocols and passwords) for User approval instead of only an empty shell.
- Proposal diffs mask SNMP community strings and SNMPv3 auth/privacy passwords as `set`/`replace`; approved and rejected proposals drop those field values from the retained payload. Field values are validated with the same rules as the GUI and API paths.

## 0.31.0 — 2026-12-16

- Lotus now acts as the agent CA. Enrollment requests may carry a PKCS#10 CSR; approval signs it with the vault CA, binds the subject and SAN to the agent ID, marks it for client authentication, and stores it for 90 days.
- Add `POST /agent/certificate` for renewal. The request is signed with the agent's ML-DSA key; `lotus-mcp` renews automatically when its certificate is missing or older than 60 days.
- Add optional agent mTLS (`agent_mtls`, off by default). When enabled, the agent TLS listener verifies client certificates against the Lotus CA and requires one on every route except enrollment and certificate renewal. The ML-DSA request signature remains the identity check.
- Schema v16: enrollment CSRs and issued agent certificates (serial, issue time, expiry, revocation) are persisted; revoking an agent also revokes its certificate record.
- Issue a CSR and store the returned certificate and CA in `lotus-mcp`; the broker presents the identity on every request once it exists.

## 0.30.0 — 2026-12-16

- Broker SNMPv3 through `lotus-exec`: new `UseMode::Snmp`, a signed `/agent/snmp` route, and an MCP `snmp_request` tool (`get` or `walk`). The executor polls the device; the credential never leaves it.
- Support SNMPv3 auth MD5/SHA-1/SHA-224/256/384/512 and privacy DES/AES-128/192/256. SNMP credentials are v3-only at save time, and protocol labels from the form are normalized (`SHA-256` → `sha256`).
- Cisco enable mode is now brokered: when an enable password is present, the executor opens an interactive SSH session, sends `enable`, waits for the password prompt, writes the password over stdin, and runs the command. The login path is unchanged when no enable password is set.
- The grant policy now accepts a brokered use mode of either `ssh_exec` or `snmp`; without this, SNMP items could never receive a grant.
- UI: SNMP form is v3-only, the community field is gone, and SNMP credentials show as brokered.
- License the project under MIT OR Apache-2.0; remove the archived agent plaintext-reveal note and tag.

## 0.29.1 — 2026-12-16

- Restore now checks whether `agent.sock` is live instead of treating a leftover socket file as a running daemon, so a clean stop no longer blocks the next restore. Permission errors fail closed.
- Add `docs/backup-restore-drill.md`: backup, offline verify, restore into two fresh data directories, recovery-phrase use, and the rollback and vault-mismatch guards, all exercised on a disposable instance.
- Add `fuzz/` with four `cargo-fuzz` targets (envelope parsing, recovery phrase, audit event line, signed agent requests), a seed corpus and a dictionary.
- Add a CI fuzz job and a scheduled mutation-testing workflow scoped to the crypto and parsing files in `lotus-core`.
- Close the mutation gaps found in the first run: backup schedule defaults, manifest version/format and audit-head agreement, equal/newer/divergent restore heads, foreign-vault refusal, envelope field and ciphertext boundaries, KDF duplicate and salt bounds, recovery payload length, and redacted `Debug` output.
- Remove a dead empty-KEM check in the hybrid envelope parser; `decode` already rejects an empty base64 field.

## 0.29.0 — 2026-12-16

- Add a per-asset `allow_private` flag (schema 15). New domain assets default to false; assets that existed before the migration keep the flag set so homelab RFC1918/ULA targets keep working.
- Refuse RFC1918, CGNAT and ULA DNS answers unless the asset opts in. Loopback, link-local, multicast and broadcast answers are still refused even with the flag set.
- Add **Allow private network addresses** to the asset form and preserve the flag when editing an asset.
- Test the opt-in round trip and private-address policy.

## 0.28.0 — 2026-12-16

- Resolve domain destinations once and pin the validated addresses for both proxy and Brokered SSH. One non-unicast answer rejects the whole resolution set.
- Refuse loopback, unspecified, link-local (including `169.254.169.254`), multicast and broadcast answers; private and ULA space remains reachable for homelab domains.
- Pass a pinned IP to `lotus-exec` with `HostKeyAlias` so `known_hosts` continues to match the authorized name. Normalize a trailing-dot host before resolution.
- Audit `proxy.deny`/`exec.request` with `dns_address` on a blocked answer and `proxy.upstream_error`/`exec.request` with `dns_lookup` on a lookup failure.

## 0.27.0 — 2026-12-15

- Record `last_seen_at` on every authenticated agent request and show it in the Agents inspector with key age and the next access expiry (schema 14).
- Add **Verify chain** to Activity. The daemon checkpoints the live segment, verifies every encrypted audit segment and checkpoint offline against the audit key, reports the first bad sequence, and reopens the audit log.
- Keep the read-only verification bundle under the data directory only for the duration of the check.

## 0.26.0 — 2026-12-15

- Link access groups to credential groups as live references. Effective credential membership is now direct credentials plus every credential currently inside each linked credential group, so credential-group changes no longer leave an environment stale (schema 13, `group_effective_items`).
- Add an effective-access preview to the access-group sheet: active agents × credentials, new access rules versus already-present rules, and an explicit reminder that removing a member does not revoke existing access.
- Filter nested credential- and asset-group rows by their contained member names, not only by the group title.
- Add **+ New** actions beside Credential groups and Asset groups so a missing group can be created without leaving the access-group sheet.
- Assert that credential field secrets never appear anywhere in the `/api/items` list response.

## 0.25.7 — 2026-12-15

- Remove the standalone Credentials and Assets lists from the access-group editor. Settings now expose only **Credential groups**, **Agents**, and **Asset groups**.
- Keep individual items reachable through their groups: each group row nests its members, and ungrouped items appear as **Ungrouped credentials** / **Ungrouped assets** group rows.
- Selecting a credential group or asset group selects all current members; deselecting clears them. Existing asset-group membership expands to its assets when the editor opens.

## 0.25.6 — 2026-12-15

- In the access-group settings sheet, show each credential group and asset group with its member items nested underneath.
- Selecting a credential group or asset group now selects all of its contained items; deselecting removes them. Existing asset-group membership is expanded to its current assets when the editor opens.
- Remove the gold styling from asset-group transfer rows.

## 0.25.5 — 2026-12-15

- Rebuild Environment as three relationship views: **Agents**, **Assets**, and **Credentials**.
- Agents is the default view: agent groups contain agents, and each agent expands to its asset groups/assets plus its credential groups/credentials.
- Assets shows asset groups, their assets, and the credential groups/credentials aligned to each asset.
- Credentials shows credential groups and their credentials, with an ungrouped branch.
- Remove the combined **All groups** scope and keep every branch fully expanded by default.

## 0.25.4 — 2026-12-15

- Reorder the Environment group branch as **Agents → Assets → Credentials**, so the tree reads who acts, where, then with what.
- Keep every Environment scope group-first: access groups stay the roots, and the Agents, Assets and Credentials scopes filter which layer of each group’s full tree is shown. All groups shows the complete tree for each access group, with the inspector carrying the linked groups, targets and credentials.
- Show credential groups inside the default All groups tree: each group’s **Credentials** branch holds credential groups with their member credentials nested underneath. Ungrouped credentials keep their own branch, and every branch renders expanded by default so the full tree is visible without extra clicks. The group edit access tree uses the same shape.
- Rework the group editor: Credential groups use the same searchable Add/Remove transfer list as Credentials, and targets split into separate **Assets** and **Asset groups** sections.

## 0.25.3 — 2026-12-15

- Agents is now an inventory tree like Credentials and Assets: access groups are the branches, agents are the leaves, and the inspector carries lifecycle actions plus a link into Environment.
- Remove credential nodes from the Assets page. Asset groups and assets are the only tree rows; alignment is not offered there.
- Make Credentials, Assets and Agents inventory surfaces. All credential alignment and authorization lives in Environment; the page copy and subtitles now say so. Selecting an asset in Environment exposes both **Align credential** and **Align credential group**.

## 0.25.2 — 2026-12-15

- Remove the synthetic Environment root and the Tree scope. Access groups are now the top level; groups that can open the vault carry an `admin · unlock` marker.
- Make Agents, Credentials and Assets scopes of the same tree: groups stay as roots, while only the selected layer remains expanded beneath them. `All groups` restores the full tree.
- Remove the redundant synthetic Credentials and Assets roots from their pages so groups and ungrouped items begin at the top level.

## 0.25.1 — 2026-12-15

- Make the full inheritance tree the default Environment view, renamed from the “All/Groups” lens to **Tree**. Access groups are the branches; agents, credentials and assets hang below them.
- Keep the Tree, Agents, Credentials and Assets lenses as progressively narrower roots so editing a layer shrinks the tree instead of showing unrelated branches.

## 0.25.0 — 2026-12-15

- Add Cisco device and SNMP credential types. Cisco stores a login secret plus an optional enable password; SNMP stores v1/v2c community or v3 auth/privacy fields. Type-specific fields are validated, encrypted inside the item payload, returned only by Reveal, and never included in list responses.
- Let Credentials and Assets align credential groups: an asset action aligns every current member, and an Environment group can pull in a credential group as a current-membership shortcut.
- Add the Environment layer lens (All / Groups / Agents / Credentials / Assets). The tree roots at the selected layer and expands only through valid edges; creation actions are limited to the active layer.
- Mark access-group rows with a restrained gold accent (left rule, group name and glyph) while leaving descendants neutral.

## 0.24.0 — 2026-12-15

- Add credential groups: user-defined folders for credentials with a name, description, and many-to-many membership. They never grant access; Environment and asset alignment remain the authorization path.
- Redesign the Credentials page as the same tree-and-inspector layout as Environment and Assets, with credential-group and ungrouped branches, a group editor, and group/credential counts.
- Unify page creation actions to “+ New …” and clarify credential-group membership in the inspector.
## 0.23.0 — 2026-12-15

- Split proposals into **Proposed**, **Approved**, and **Deleted** sections, with Proposed selected by default and per-section counts.
- Admin delete now archives a proposal as `deleted` instead of removing the row, so the Deleted section is durable; rejected, withdrawn, and failed proposals also live there for review. Deleted is read-only.
- Scrubbing a deleted proposal removes any staged secret before it appears in the archive.
## 0.22.1 — 2026-12-15

- Mask proposal secrets as `***` in the GUI diff; the server continues to return only the `set`/`replace` marker, never the value.
- Add proposal selection checkboxes, **Select all**, and **Delete selected** for deleting one or many proposals at once.
- The footer now reports the actual access path (`Local only` or `Network · host:port`) instead of always claiming `Local only · 127.0.0.1`.

## 0.22.2 — 2026-12-15

- Add **Approve selected** to the proposal bulk bar; pending proposals are approved and applied sequentially, non-pending selections are skipped, and partial failures stay selected.
- Clarify secret states in the proposal diff: `—` means no current value/record, `not set` means an existing empty secret or an omitted secret, and `***` means a hidden secret.

## 0.22.0 — 2026-12-15

- Admins can delete any proposal from the GUI Proposals tab. Deleting a pending proposal discards it without applying it; deleting a decided proposal removes the record while leaving the applied change in place. Audited as `proposal.delete`.

## 0.21.1 — 2026-12-15

- Scrub the staged secret from the proposal payload after approval, rejection or withdrawal; the target item remains the only copy.

## 0.21.0 — 2026-12-15

Credential proposals may carry secrets.

- `credential.create` and `credential.update` proposals accept a write-only `secret` field (aliases `password`, `token`, `api_key`, `private_key`). The secret is encrypted in the proposal payload under the vault key.
- Proposals, lists and agent responses return only `secret_payload` and a `secret: set` / `replace` marker; the value is never included in a diff or tool result.
- Approval applies the proposed secret; an update without a secret preserves the existing one. The admin Reveal path remains the only way to read it back.

## 0.20.0 — 2026-12-15

Agent-staged proposals.

- Agents can stage metadata-only changes over MCP with `propose_change`, inspect them with
  `list_proposals` and `get_proposal`, and withdraw a pending request. Supported kinds cover
  credentials, assets, asset groups, and environment membership.
- Proposals are encrypted under the vault key and bound to the owning agent. A proposal never
  contains a secret: a credential create is an empty shell and a credential update preserves the
  existing secret.
- The GUI adds a **Proposals** tab with a current-versus-proposed diff and explicit Approve and
  Reject actions. Approval applies the change and records `proposal.approve` / `proposal.apply`;
  agents cannot approve their own proposals.
- Schema 11 adds the encrypted `proposals` table.

## 0.19.0 — 2026-12-15

Agent plaintext reveal removed.

- Credential disclosure to agents is no longer configurable. `AgentAccessMode` and
  `GroupAccessMode` no longer have a `plaintext` variant, `allow_redeem` is removed from policies,
  `UseMode::Redeem` is removed, and `/agent/redeem` plus the MCP `request_credential` and
  `redeem_credential` tools are gone. Agents use `ssh_exec` or `proxy_request`.
- The admin GUI can still reveal an item for vault management; that route is not exposed on the
  agent listener.
- Legacy `plaintext` access-mode values normalize to `brokered`. Legacy encrypted policy bodies
  that contain `allow_redeem` remain readable and the field is ignored.
- The pre-removal implementation is archived at tag `archive/plaintext-reveal-0.18.10`.

## 0.18.10 — 2026-12-15

API token auth and invariant coverage.

- API token credentials can set a per-credential `header` and optional `prefix`. The automatic
  proxy route sends `<prefix> <token>` in that header; empty header/prefix preserves the raw
  `Authorization` behavior. Invalid header names and CR/LF prefixes are rejected at item creation.
- Added a header/prefix editor to the credential sheet and returned both fields on reveal.
- Added fault-injected audit sync failure coverage, an exhaustive agent-listener admin-route
  probe, and `/proc` process-hardening flag coverage for core dumps, dumpable state and mlock.

## 0.18.9 — 2026-12-15

Proxy input hardening.

- Header credentials are validated as HTTP header values before the grant is redeemed. A secret
  containing CR/LF is denied with `proxy.deny` reason `header` and leaves the grant active.
- Added integration coverage for non-HTTP URLs, embedded URL userinfo, request bodies above
  64 KiB, and upstream redirects that must not be followed.
- Added a network-asset check proving hostnames are not resolved as IP scope.

## 0.18.8 — 2026-12-15

Proxy hardening.

- Proxy authentication is validated before the one-use grant is redeemed. A password credential
  without a username now denies with `proxy.deny` reason `username` and leaves the grant active,
  instead of spending the grant and then failing.
- Added an automatic form-login proxy route test with a local login/echo server, plus a
  grant-preservation check for the missing-username path.

## 0.18.7 — 2026-12-15

MCP route descriptions.

- `proxy_request` now advertises automatic proxy routes: Lotus uses an explicit route when present,
  otherwise resolves an ephemeral route from the credential's effective asset alignment. Password
  credentials use form login and tokens use an `Authorization` header.

## 0.18.6 — 2026-12-15

Activity actor names.

- Audit actor ids are namespaced (`agent:<id>`); the UI now strips that namespace before looking
  up the enrolled agent name. This fixes labels such as `Agent agent:bd…` in both the list and
  bloom tooltip.

## 0.18.5 — 2026-12-15

Activity names.

- Activity list and bloom tooltip now resolve the agent id to the enrolled agent name.
- The event list refreshes its labels after agents load, so opening Activity before management data
  is ready no longer leaves `AGENT` / raw ids in place.

## 0.18.4 — 2026-12-15

Automatic proxy routes and Activity colors.

- Proxy requests now build an ephemeral route from the credential's effective asset alignment when no
  explicit route exists. The route is re-checked on every request and is never persisted.
- Removed the Requests tab from the GUI. Proxy and SSH requests are visible in Activity.
- Activity bloom petals distinguish SSH requests (green) from proxy requests (gold); denials remain red.

## 0.18.3 — 2026-12-15

Editor clarity.

- Environment group editing now shows every credential, agent, and target in one list with an
  explicit Add or Remove action, instead of splitting entries between available and selected
  columns.
- Asset groups render in gold, and the target section is labeled **Targets & groups** so it is
  obvious when a group is being assigned.

## 0.18.2 — 2026-12-15

Authorized target lists.

- The environment group editor now renders the selected targets — both individual assets and
  asset groups — in the Authorized targets column. Previously the selected list was always empty
  because it was filtered against an empty set.

## 0.18.1 — 2026-12-15

Activity names.

- Activity list and bloom targets show the enrolled agent's name instead of the raw audit
  identifier; deleted agents fall back to a short identifier. Asset and credential targets use
  their display names where available.

## 0.18.0 — 2026-12-15

Network and domain asset scopes.

- Assets are now IP/subnet or domain scopes. A network authorizes any IP and any port inside
  its CIDR; a domain authorizes that name (or `*.parent` subtree) on any port. The MCP client
  chooses the concrete target for SSH (`target`, `port`) and HTTP (`url`).
- Single IPs are accepted as `/32` network assets. Legacy host and URL rows remain readable and
  are mapped to a domain or network scope when edited.
- Proxy policies accept network and domain scopes; URL assets keep their origin/path behavior.
  Environment saves align every credential to every authorized target.
- Added network/domain scope tests. 152 tests pass; formatting and clippy are clean.

## 0.17.2 — 2026-12-15

Environment-to-credential alignment.

- Saving an environment group now aligns every credential in that environment to each asset
  group the environment authorizes. Credentials no longer sit stranded after an asset group is
  added to their environment.
- Existing direct asset alignments are preserved; the save only adds credential-to-asset-group
  links and records a `group.align` audit event when it creates any.
- Added a store regression test for auto-alignment and idempotency. 150 tests pass; formatting
  and clippy are clean.

## 0.17.1 — 2026-12-14

Page template and sheet polish.

- Asset create/edit now opens in the same right-side sheet pattern as
  Environment. The inline add-asset and add-asset-group cards are gone.
- Agents and Credentials use the same page template: the page shows its
  records, and one primary create action sits in the shared page header.
  Their inline add forms moved into sheets.
- Asset groups and credential alignment each have their own sheet; the tree
  and inspector remain the only content on the page.
- The audit pond blooms are larger, with a taller pond stage and correct
  singular labels.
- 149 tests pass; formatting and clippy are clean.

## 0.17.0 — 2026-12-14

Web authentication modes and the audit pond.

- **HTTP Basic proxy authentication.** A proxy route can now use the
  credential's username and secret to send `Authorization: Basic ...` instead
  of a fixed header value.
- **Form login proxy authentication.** A proxy route can fetch the login page,
  submit the configured username/password fields (plus optional extra fields),
  keep the returned cookies for that one request, and discard them afterwards.
  The agent never receives the session or the password.
- **Audit pond.** Activity now draws one stemless bloom per actor: agents,
  the vault, and the admin GUI login each have their own bloom. Petals retain
  the agent/host/denied semantics, and the stem is gone.
- **Asset tree.** Assets now uses the same tree-and-inspector layout as Environment: asset groups hold assets, assets hold aligned credentials, with an Ungrouped branch and edit/delete actions.
- 149 tests pass; formatting and clippy are clean.

## 0.16.0 — 2026-12-14

Network GUI access and audit bloom.

- **Optional TLS network GUI.** Settings can now start a second GUI listener on
  one concrete, non-loopback interface address. It always uses the generated
  Lotus CA and TLS leaf; the existing loopback listener remains available as
  the recovery path.
- **Source-IP allowlist.** Every request to the network GUI is checked against
  an IP/CIDR allowlist at the HTTP middleware, before host, origin, CSRF or
  session checks. Loopback is always allowed; whole-internet CIDRs are
  rejected.
- **Runtime lifecycle.** Enabling, changing or disabling the network GUI
  starts or stops the second listener without restarting `lotusd` or locking
  the vault. Settings persist in `gui.json` under the data directory.
- **Activity bloom.** The Activity tab defaults to a canvas bloom: one petal
  per agent or host path, longer gold host petals, red denied paths, a slowly
  turning field, and an admin stem to `localhost`. The full event list remains
  one toggle away and retains paging and hover details.
- 144 tests pass; formatting and clippy are clean.

## 0.15.0 — 2026-12-14

Target-based authorization: assets, asset groups and brokered HTTP targets.

- **Assets replace execution policy.** Schema 10 adds `assets`, `asset_groups`,
  `asset_group_assets`, `credential_assets`, `credential_asset_groups`,
  `group_assets` and `group_asset_groups`. A target is a `host` (address and
  port), a `network` (CIDR selector), or a `url` (HTTP/HTTPS origin plus an
  optional path prefix).
- **Many-to-many alignment.** A credential can be aligned to many assets and
  asset groups; one asset can accept many credentials. Alignment says what the
  credential can open. It does not copy the credential.
- **Environment authorization is an intersection.** An agent reaches a
  credential only when the agent, the credential and the target are all in the
  same environment and the credential is aligned to that target. Removing any
  edge closes the path immediately.
- **Brokered SSH takes an `asset_id`.** The daemon resolves the host and port
  from the asset, takes the username from the credential, rejects non-host
  assets, and still pins `known_hosts` in `lotus-exec`. Ports other than 22 are
  supported. Command arguments are no longer matched against an allowlist or
  rejected for shell syntax: the broker is not a command-control system.
- **Brokered HTTP resolves URL assets.** A proxy policy may name a URL asset
  instead of a host/path allowlist. The daemon enforces the asset's scheme,
  host, port and path boundary (`/v1` permits `/v1` and `/v1/x`, not `/v10`),
  and requires environment access to that asset. Legacy host/path policies
  remain readable.
- **Assets tab and environment target selectors.** The GUI adds asset and
  asset-group CRUD, per-credential alignment, and Available/Authorized target
  lists in the environment sheet. The environment tree is asset-first: it shows
  an asset or asset group, then the credentials aligned to it. The old
  credential-URL-derived host view is gone.
- **`ssh_policy` removed.** The item payload no longer carries an SSH execution
  policy; `has_use_policy` becomes `has_asset_alignment`, and existing
  credentials must be aligned to assets before Brokered SSH can use them.
- 140 tests pass; formatting and clippy are clean.

## 0.14.0 — 2026-12-14

Per-agent vault unlock, group access schedules and the four-state badge strip.

- **Direct per-agent vault unlock.** Schema 9 adds `agent_unlock_keys`,
  `agent_unlock_vault` and `agent_unlock_wraps`. An agent set to
  `unlock_mode: allowed` gets its own ML-KEM-768 wrap, so it can unlock without
  joining a group; `inherit` still uses group wraps and `denied` refuses both.
  Enabling requires an unlocked vault and an agent with a KEM key.
- **Group access schedules.** Groups now have the same recurring window,
  expiry and auto-delete fields as agents. A group schedule gates credentials
  granted through that group and the group's unlock path; direct agent grants
  are unaffected. Group schedules are audited as `group.season.set`,
  `group.season.delete` and `group.autoprune`.
- **Schedules tab** now edits agents and groups in one form; the group sheet
  shows its schedule summary with an **Edit schedule** action.
- **Four badges on every agent and group card:** time lock, vault unlock,
  brokered use and plaintext reveal. Inactive badges stay subdued; the active
  disclosure badge is mutually exclusive, and `inherit` leaves both muted.
- 141 tests pass; formatting and clippy are clean.

## 0.13.0 — 2026-12-14

Agent access inheritance, time-locked badges and an in-sheet schedule link.

- Groups and agents now carry an access mode. A group selects **Brokered Use**,
  **Plaintext Reveal**, or **Inherit existing rules**; an agent can inherit the
  group decision or override it. An explicit agent override wins; otherwise any
  brokered group wins over a plaintext one. The credential rule must still
  permit redemption, so a mode can restrict access but never grant a policy.
- Agent settings gain **Credential disclosure** and **Vault unlock** controls.
  Vault unlock can inherit from groups or deny; individual grants remain a
  group capability because the ML-KEM wrap is issued per unlock group.
- Agent access changes are audited as `agent.access`.
- Agents with an access schedule, expiry or auto-delete show a small clock/lock
  badge in the Agents and Environment views; always-open agents show no badge.
- The agent sheet shows the current access schedule and an **Edit schedule**
  action that opens the Schedules tab with that agent selected. The Schedules
  tab remains the fleet view.
- Schema v7 adds `groups.access_mode`, `agents.access_mode` and
  `agents.unlock_mode`; existing rows migrate to `inherit` so their policy
  behavior is preserved.
- 138 tests pass; formatting and clippy are clean.

## 0.12.0 — 2026-12-13

MCP agent enrollment and ML-KEM-768 unlock groups.

- Audit event bodies are now encrypted at rest with XChaCha20-Poly1305. Each
  record exposes only its sequence, event hash, nonce and ciphertext; the AAD
  binds the segment index and sequence. The audit key is derived from the audit
  signing seed sealed under the vault key and is dropped on lock. Legacy
  plaintext segments are migrated atomically on the next unlock.
- `lotus-verify` accepts `--key-file` or `--passphrase-file`; `lotus restore`
  accepts `--passphrase-file` to decrypt encrypted audit bundles. Verification
  without the key refuses encrypted bundles instead of treating missing plaintext
  as valid.
- Use-only SSH now matches commands by exact argv, passes an explicit key/password
  authentication kind to `lotus-exec`, rejects replayed or stale exec requests,
  and has executor tests for argument validation, authentication selection,
  output caps and timeout cleanup.
- Credential types now declare explicit use modes (`redeem`, `proxy`, `ssh_exec`);
  `GET /api/items` and detail responses expose them, and proxy policy creation
  rejects unsupported item types.
- The MCP broker exposes `proxy_request` and returns each credential's
  `use_modes` in `list_credentials`.
- `lotus-exec` now parses the UID field from `/etc/passwd` correctly; the
  previous lookup compared the password placeholder, so the executor refused to
  start with `allowed user lotus does not exist`.
- `lotus-exec` starts in the unprivileged container with `PrivateDevices=false` and a closed device
  cgroup allowing only `/dev/null`, `/dev/urandom` and `/dev/random`; a private
  `/dev` is mounted `nodev` in this LXC and makes SSH's `/dev/null` open fail.
- `lotus-exec` only adjusts the socket parent's mode when the executor owns it;
  it no longer changes an arbitrary directory such as `/tmp`.
- New access rules are brokered by default: group apply, direct grants and
  enrollment create `allow_redeem = false` policies. Plaintext requires an
  explicit **Allow plaintext redemption** setting; legacy policies are migrated
  on the next unlock. Agents whose rules have no brokered path show a key badge
  in the client list.
- On unlock, legacy policy bodies that predate `allow_redeem` are rewritten to
  brokered access in one transaction. The migration is idempotent, leaves an
  explicit plaintext opt-in untouched, bumps the policy version, and writes a
  `policy.migrate` audit event before changing the rows.
- The executor accepts remote command flags such as `hostname -f`; host and
  user values still reject leading dashes. The SSH policy and executor now use
  the same argument grammar. A membership-only group save preserves each
  existing rule's plaintext setting, and an explicit checkbox is required to
  change it. The item list reports `has_use_policy`, and the Agents tab warns
  when a brokered rule has no use-only path. Known-host provisioning is
  documented with an out-of-band fingerprint check.
- Added pending agent enrollment: an agent submits ML-DSA-65 and ML-KEM-768 public
  keys, the GUI shows a short verification code and fingerprints, and the User
  approves or denies it. Private keys never leave the agent.
- Added `lotus-mcp`, a local MCP broker that owns the agent keys, exposes
  enrollment, unlock, identity, credential-list, request, and redeem tools, and
  forwards only signed requests.
- **Environment is now a full-width inheritance tree.** The four-panel resource
  board is retired; groups, agents, credentials and hosts are nodes in one tree,
  with a quiet inspector for the selected branch. Rows can be dragged or moved
  with the arrow controls; ordering is a browser-local view preference and never
  changes access. The tree retains the group editor, agent access editor and
  credential actions. The old board remains hidden in the DOM for compatibility.
  Each layer now steps inward in the tree: group, agent, credential, then host. A
  quiet **Credentials** subheading under each group keeps the group-wide bundle
  visible without pretending the credentials belong to one agent. The gold
  open-lock icon is back on groups that can unlock and on agents that inherit it.
- `GET /api/items` now returns a derived `host` for tree display without exposing
  the full stored URL (which remains behind the audited reveal path).
- Added the use-only SSH executor source: a separate `lotus-exec` binary, Unix-socket
  protocol, peer-UID check, strict host/user/command policy, pinned `known_hosts`,
  and output-only responses. The binary is installed, but the executor user,
  `known_hosts`, and systemd service are not yet deployed, so `ssh_exec` is not
  live; raw `redeem_credential` remains available for credentials without an
  `ssh_policy`.
- Added group `Can unlock`: Lotus seals a group key under the vault key, wraps the
  vault key under that group key, and delivers ML-KEM-768 wraps individually to
  active group members. Members can unlock; non-members cannot use a leaked key.
  Unlock groups show a gold open-lock icon in the Environment and agent trees.
- Agent unlock now initializes the audit log and grant-signing key, so an
  agent-unlocked vault can issue and redeem grants without a GUI session.
- The GUI shows the passphrase form when the vault is agent-unlocked but the
  browser has no management session, instead of an empty vault view.
- Added SSH key generation to the credential form: Ed25519 keypairs are created
  in the daemon, the private key is stored encrypted, and the public key is
  shown for GitHub or `authorized_keys`.
- The sidebar is collapsible from a **Menu** control: condensed mode shows only
  line icons, expanded mode shows icons and labels; the choice persists locally.
- Selecting an agent in Environment exposes **Edit agent access**. The agent
  sheet lists direct credentials with **Remove** and a grant control, so a
  drag-and-drop assignment is not a one-way action. The same **Edit access**
  action is on the Environment agent card and the Agents-tab card; **Rename**
  is a separate action.
- Policy removal rejects credentials inherited through a group. Group-applied
  policies look identical to direct grants, so the API checks group membership
  before deleting and audits `policy.delete` with both agent and credential.
- The topbar tagline is **Let Only The User See**. The old `L`/`Lotus Local
  vault` sidebar lockup is gone.
- TLS SANs can be extended with `LOTUS_TLS_NAMES` (comma-separated) so an
  existing agent hostname survives a certificate reissue.
- Added agent unlock endpoints. The agent listener remains unlock-only and has no
  admin routes.
- Schema v6: agent KEM keys, pending enrollments, group unlock keys, vault wraps,
  and per-agent wraps. Existing v5 data migrates by adding columns and tables.
- 106 tests cover the vault; formatting and clippy are clean.

## 0.11.2 — 2026-12-13

Access groups are the only access control.

- Removed the high-risk / require-approval model entirely. Group membership grants access; an
  agent with a credential in its group receives an active one-use grant immediately. There is no
  separate per-policy, per-proxy, or per-group approval switch.
- Applying a group creates missing grant policies and clears any legacy high-risk flag on its
  existing grant policies. Explicit deny/proxy policies are not converted.
- Removed the high-risk checkbox and approval label from proxy routes and group cards. The agent
  path always issues an active grant once the policy and bounds check.
- The purpose remains a vault that agents actually use: access is controlled by group membership,
  not by manual approval.
- 98 tests pass; formatting and clippy are clean.

## 0.11.1 — 2026-12-13

Environment and Access groups are one workspace.

- The separate **Access groups** tab is gone. **Environment** is now a four-panel workbench:
  **Groups**, **Agents**, **Credentials**, and **Hosts** on the left, with a live access tree
  pinned down the right side.
- Selecting a group, agent, credential, or host updates the tree immediately. The tree also
  refreshes after an add, edit, group change, or drag/drop assignment.
- Group cards are drop targets; credential and agent cards are draggable. Clicking a group selects
  its tree; **Edit group** opens the existing group sheet.
- The tree uses the same group and agent inheritance model as before, including direct assignments.
- 98 tests pass; clippy and formatting are clean.

## 0.11.0 — 2026-12-13

A visual environment map and a simpler, standard access model.

- **Environment** is now the home screen: agents, access groups, credentials, and hosts are shown
  as a layered map. Drag a credential onto a group or agent, or drag an agent into a group.
- Clicking a group or agent opens its **access tree**, showing inherited and direct paths from
  credentials to hosts.
- **Privileges** are now **Access groups**; **Seasons** are **Access schedules**; the garden verbs
  are gone from the interface. Credentials, agents, requests, activity, backups, and settings use
  plain security language.
- Agent enrollment accepts a dragged `.hex` or `.pub` public-key file, rejects a 64-character
  private seed, and labels the vault-generated private seed and one-time claim token separately.
- Credentials are added in a short form with account, host/URL, and secret fields.
- 98 tests pass; clippy and formatting are clean.

## 0.10.7 — 2026-12-12

Automatic remote access, network backups, and a quieter privilege flow.

- **Remote agents** is now a switch in the Agents tab. Turning it on generates a private CA and a
  server certificate automatically, starts the TLS listener on `0.0.0.0:9443`, and offers the CA
  for download. No OpenSSL commands, no certificate files to wire up. The CA is stable across
  restarts; the leaf is reissued with the current host names and addresses.
- A **Backups** tab stores a destination and schedule. Supported destinations are the local data
  directory, an NFS export, and an SMB share. NFS and SMB are written directly by pure-Rust clients
  because the daemon runs unprivileged; no kernel mount or root helper is involved. SMB passwords
  are sealed under the vault key and never returned by the API.
- Scheduled backups run daily or weekly in a chosen timezone, only while the vault is unlocked.
  The tab shows the last result, the next run, and the local bundles; **Back up now** works
  immediately and the header Backup button uses the configured destination.
- Privilege editing moved into a right-side sheet. **Save & apply access** is one action: it saves
  the bundle and creates the missing access rules. The separate Graft button is gone from the
  normal flow. Removing a member still does not revoke access already granted, and the sheet says
  so.
- 95 tests pass; clippy and formatting are clean.

## 0.10.6 — 2026-12-12

Seasons: a per-agent access calendar.

- The **Seasons** tab sets an agent's recurring access window: always open, or certain weekdays
  and times in an IANA timezone (daylight saving included). Outside the window every agent request
  is refused with `agent is outside its season`.
- Optional **access expires** stops access without deleting the agent. Optional **auto-delete**
  removes the agent, its privileges and grants; a background sweep runs once a minute while the
  vault is unlocked and audits `agent.autoprune`.
- Schema version 5 adds `agent_seasons`; `season.set`, `season.delete` and `agent.autoprune` are
  audited, and the Logs tab maps raw actions to the field vocabulary.
- The administration surface is reworked: **Groups** became **Privileges** with a drag-and-drop
  credential/agent builder, the general policy editor is gone, and the old Privileges tab is now
  **Proxy** (proxy routes and grant approvals). Enrolled agents render as cards with seed and
  season state. Logs page backwards through the audit chain with a cursor.
- 90 tests pass; clippy and formatting are clean.

## 0.10.5 — 2026-12-12

TLS for remote agents, without an SSH tunnel.

- Optional TLS 1.3 agent listener (`agent_tls_bind`, `agent_tls_cert`, `agent_tls_key`, plus
  `--agent-tls-*` and `LOTUS_AGENT_TLS_*`). It serves the same `/agent/*` router as the Unix
  socket, using a normal CA-signed server certificate. Requests remain ML-DSA-65 signed; the
  initial seed claim is authenticated by the one-time token.
- `lotus mcp-stdio` accepts `--url https://host:port` and `--ca <pem>` to speak MCP to the TLS
  agent listener. `--url` refuses plain HTTP.
- The GUI stays on loopback; only the agent API is exposed. This removes the SSH tunnel from the
  agent path, not from User administration.
- 86 tests pass; clippy and formatting are clean.

## 0.10.4 — 2026-12-12

One-time agent seed pickup with a visible handoff in the GUI.

- Vault-generated agent seeds are now held encrypted under the vault key until the agent claims
  them. Enrollment returns a one-time claim token (valid for 24 hours); the encrypted seed is
  deleted immediately after the first successful claim.
- New `POST /agent/claim-seed` and MCP tool `claim_seed` let an agent retrieve its seed once and
  store it locally. A second claim fails.
- `GET /api/agents` reports `seed_status` (`none | pending | claimed | expired`). The agent row
  shows pending/expired, and the enrollment card fades out when the seed is claimed.
- `agent.seed_claim` is written to the audit chain, so the Logs tab shows the handoff.
- Schema version 4 adds the `agent_seeds` table.
- 86 tests pass; clippy and formatting are clean.

## 0.10.3 — 2026-12-12

Tabbed administration, named groups, and agent lifecycle controls.

- The vault is now split into **Credentials**, **Groups**, **Agents**, **Privileges** and
  **Logs** tabs. The page no longer grows into one long scroll.
- Groups are named bundles of credentials plus the agents they should reach. **Apply**
  creates the missing grant policies for every active agent × credential pair; existing
  policies are left untouched, and the result reports created/skipped/revoked counts. Editing
  or deleting a group never revokes access by itself.
- Groups can require approval for every resulting grant (`high_risk`).
- The **Logs** tab reads the audit chain through `GET /api/events` and shows newest first.
- Agents gain a reversible **Disable/Enable** toggle and a **Delete** action. Delete removes
  the agent, its policies, grants and group memberships; audit history remains.
- Schema version 3 adds `groups`, `group_items` and `group_agents`.
- 85 tests pass; clippy and formatting are clean.

## 0.10.2 — 2026-12-12

Agent enrollment without sending the private seed through the browser.

- `POST /api/agents` accepts an optional `public_key`. When present, the vault
  stores that verifying key and never generates or returns a seed. Blank keeps
  the original one-time-seed enrollment path.
- New `lotus agent-keygen --out <file>` generates an ML-DSA-65 keypair on the
  agent host, writes the seed as mode `0600` with `create_new` and prints only
  the public key.
- The Agents panel has an optional **Agent public key** field and a clear
  enrollment result: public agent ID, private seed only when the vault
  generated it, copy buttons, and an explicit warning about handing the seed to
  the agent.
- `docs/agent-enrollment.md` documents both enrollment paths and the
  deny-by-default policy step.
- 84 tests pass; clippy and formatting are clean.

## 0.10.1 — 2026-12-12

Deployment fix for the agent socket.

- `lotusd` now takes `agent_socket` from `--agent-socket`, `LOTUS_AGENT_SOCKET`
  or the config file, defaulting to `<data_dir>/agent.sock`. The deployed
  config uses `/run/lotus/agent.sock` so the `lotus-agents` group can
  reach a socket outside the 0700 data directory.
- `deploy/lotusd.service` adds the `lotus-agents` supplementary group;
  `deploy/lotus.tmpfiles.conf` creates the run directory mode `2750`
  `lotus:lotus-agents`, so a newly bound socket inherits the agent group.
- `lotus doctor [--data-dir] [--socket]` checks the configured socket rather
  than assuming it lives under the data directory.
- 83 tests pass; clippy and formatting are clean.

## 0.10.0 — 2026-12-12

M8 hardening and release tooling.

- `lotusd` disables core dumps (`RLIMIT_CORE=0`), clears `PR_SET_DUMPABLE` and
  calls `mlockall(MCL_CURRENT|MCL_FUTURE)` before the async runtime starts.
  Release builds refuse to start if `mlockall` fails; debug builds warn so the
  GUI remains usable without raising the memlock limit.
- The daemon accepts `--config FILE` (`data_dir`, `bind`, `idle_seconds`,
  `kdf_m`, `kdf_t`, `kdf_p`); flags override the file. `deploy/lotusd.service`
  and `deploy/config.toml` provide the hardened systemd deployment.
- `lotus doctor` checks data-directory and socket modes, core and memlock
  limits, and active swap.
- `scripts/reproducible-build.sh` builds the workspace twice in isolated
  directories and compares every binary byte for byte.
- `scripts/sbom.py` and `scripts/check-sbom.py` generate and verify a CycloneDX
  1.5 SBOM whose metadata component hash covers the exact binary.
- New `lotus-release` tool: offline SLH-DSA-SHA2-128s key generation, signing
  and verification. `scripts/release.sh` builds, hashes, SBOMs and signs all
  release binaries; the private key never enters the repository or the vault.
- 83 tests pass; clippy and formatting are clean.

## 0.9.0 — 2026-12-12

M7 complete: recovery key, backup and restore.

- Setup now returns a one-time 24-word recovery phrase. The words are the BIP-39
  English encoding of a random 256-bit recovery key, with an 8-bit checksum;
  the phrase and key are never stored.
- The vault key is wrapped a second time under the recovery key. Recovery with
  the phrase plus a new passphrase replaces the passphrase wrap and leaves all
  item ciphertext, policies and the audit key untouched.
- `POST /api/recover` is available before unlock, uses the pre-login CSRF token
  and returns a normal session on success. Failed phrases are indistinguishable
  from failed passphrases.
- `POST /api/backup` writes a signed bundle under `<data-dir>/backups/`: a
  SQLite online-backup snapshot, sealed audit segments and checkpoints, the
  audit public key, and a manifest carrying the vault id and audit head.
- The manifest is signed with ML-DSA-65. Restore verifies the manifest, the
  audit bundle and the public-key binding before copying anything.
- `lotus backup` and `lotus restore` operate offline; restore refuses a bundle
  whose audit head is older than the local head, or whose vault id differs.
- The GUI has a recovery-phrase panel, a recovery form, and a Backup button.
- Backup and restore tests cover the SQLite snapshot, item decryption after
  restore and audit-head rollback refusal.
- 81 tests pass; clippy and formatting are clean.

## 0.8.0 — 2026-12-12

M6 complete: REST and MCP parity on the agent surface.

- `GET /agent/items` lists only the items for which the calling agent has a
  non-deny policy. It returns ids, type, versions and policy mode; item names
  stay encrypted and are never returned.
- `GET /agent/events` returns the calling agent's own audit events, newest
  last, capped at 200. Filtering is by actor id; another agent's events are not
  visible.
- `POST /agent/mcp` speaks JSON-RPC 2.0 and streamable-HTTP-shaped MCP:
  `initialize`, `ping`, `tools/list` and `tools/call`. The six tools are
  `whoami`, `list_items`, `request_grant`, `redeem_grant`, `proxy_request` and
  `my_events`; none of the GUI/admin verbs exists there.
- MCP tool calls reuse the REST handlers through the same router, so policy,
  signature, audit, TTL, use-count and proxy checks cannot drift between the
  two surfaces.
- `lotus mcp-stdio` is a dependency-free stdio-to-Unix-socket bridge for MCP
  clients that cannot speak HTTP.
- The agent listener accepts up to 64 KiB per request to match the proxy body
  cap; the GUI listener keeps its 16 KiB cap.
- 71 tests pass, including a parity test that enumerates the six tools, verifies
  that admin verbs are absent, redeems a grant through MCP, and checks
  per-agent event isolation.

## 0.7.0 — 2026-12-12

M5 complete: proxy mode and the agent-management panel.

- Proxy policies carry encrypted host, path, method and header allowlists. The
  daemon rejects redirects, non-HTTP(S) schemes, userinfo, oversized bodies,
  non-allowlisted destinations and methods, and any response over 64 KiB.
- `/agent/proxy` validates the signed request and a `proxy` grant, spends one
  use, attaches the secret as the configured header, calls the allowlisted
  destination with a 10 s timeout, and returns the upstream response without
  ever returning the vault secret to the agent.
- Proxy denials and upstream failures are audited (`proxy.request`,
  `proxy.deny`, `proxy.allow`, `proxy.upstream_error`).
- The GUI now has agent enrollment with a one-time seed, policy editing
  (including proxy fields), agent revocation, and grant approve/deny/revoke.
- Schema version 2 migrates a version 1 database in place, including the
  `meta` upsert fix found while opening an M4 database.
- 69 tests pass; clippy and formatting are clean.

## 0.6.0 — 2026-12-12

M5 agent and grant core. Proxy mode is deliberately deferred; the agent
request path returns `501` for it and audits the denial.

- Agent enrollment from the GUI API returns an ML-DSA-65 seed once; the daemon
  stores only the verifying key.
- Deny-by-default policies are stored per agent/item, with the mode duplicated
  in the clear index and the encrypted policy body. A mismatch is rejected.
- Agents request grants over `/agent/request` on a Unix socket. The request is
  signed with the agent key; the policy must allow the requested mode.
- Grants are signed by the daemon, carry a TTL and one use by default, are
  listed for the GUI, and can be approved, denied or revoked. Redemption is
  signed with a fresh nonce and refuses a second use or an expired grant.
- Canary items are checked before policy. Any agent read increments the alert
  counter and writes a denied `item.reveal` event.
- Requests are rate-limited to ten per agent per minute; default deny,
  TTL bounds and revoked agents are audited.
- GUI APIs for agents, policies and grants; the visual management panel is
  still pending.
- 67 tests pass; clippy and formatting are clean.

## 0.5.0 — 2026-12-12

M4 complete: the local GUI and the daemon that serves it.

- `lotusd` serves an embedded static GUI on `127.0.0.1:8710`; non-loopback
  binds are refused.
- First-run setup, unlock, lock, item list, create, update, delete and explicit
  reveal. Item names are decrypted for the list; the clear index still holds
  only ids, type, versions and timestamps.
- Session cookie is `HttpOnly`, `SameSite=Strict`, short-lived and cleared on
  lock. A per-session CSRF token is required for every state change; the
  pre-login token is required for setup and unlock.
- Host and Origin allowlists, CSP `default-src 'self'`, `nosniff`, frame denial
  and `no-store`. Requests without the allowed Host are rejected; state changes
  without the allowed Origin or CSRF token are rejected.
- Auto-lock after 15 minutes idle and on `SIGUSR1`; the locked daemon returns
  `423` for every item path. GUI disconnect and suspend hooks remain.
- The audit signing seed is generated on first use, sealed under the vault key
  and stored in the database; setup, unlock, metadata reads, create, update,
  delete, reveal and lock are audited.
- The GUI is plain HTML/CSS/JS with no framework, no inline script or style and
  no external assets.
- 65 tests pass; clippy and formatting are clean.

## 0.4.0 — 2026-12-11

M3 complete: the audit chain and the offline verifier.

- Canonical JSON with sorted keys, compact separators and UTF-8, and a
  SHA-256 hash over the exact record with `hash` removed; the first event uses
  a zero `prev_hash`.
- Append-only segment files, fsynced before an append returns; a write or sync
  failure truncates back and poisons the log. Segments roll at 64 MiB, 24 hours
  or 1,000 events.
- ML-DSA-65 signed checkpoints over canonical checkpoint JSON, with the public
  key written beside the log.
- Strict event validation: actor, action, target, request id, grant id, denial
  reason, source and the detail allowlist.
- `AuditLog` create/open/append/close/export; `AuditLog::open` re-verifies
  every checkpoint signature before appending. `verify_bundle` recomputes every
  hash, verifies every checkpoint signature and reports the first bad sequence.
- `lotus-verify <bundle-dir>` verifies an exported bundle without the daemon or
  its keys.
- Tests cover 10,000 events, one-byte edits, reordering, tail truncation,
  checkpoint signature tampering, checkpoint tampering at open, multiple
  segments and the CLI.
- 60 tests pass; clippy and formatting are clean.

## 0.3.0 — 2026-12-11

M2 complete: the encrypted SQLite item store.

- `Store` with the `meta` and `items` schema, WAL journaling and
  `synchronous=FULL`.
- Vault initialization stores the passphrase envelope; unlock reads it back and
  derives the vault key.
- Item CRUD through the core: insert, get/decrypt, update with version bump,
  delete, and a metadata-only list.
- Name, username, URL, notes and secret live inside the encrypted blob; the
  clear index holds only id, coarse type, version and timestamps.
- Test reads the raw database and WAL files and proves the item name and secret
  do not appear.
- Kill -9 crash test: a child writer is killed mid-loop, then the database is
  reopened, `integrity_check` passes, and every surviving item decrypts.
- 42 tests pass; clippy and formatting are clean.

## 0.2.0 — 2026-12-11

M1 complete: the key hierarchy and envelope format are implemented and tested.

- Argon2id root-key derivation with validated parameters and the reference KAT
  (`password` / `somesalt`, m=256 KiB, t=2, p=1).
- Root key unwraps a random vault key; the vault key derives per-item keys with
  HKDF-SHA-256 over the item id.
- XChaCha20-Poly1305 item encryption with AAD binding the item id and version.
- Strict tagged envelopes: `v1:argon2id`, `v1:xchacha20poly1305`, and the
  `v2:hybrid-x25519-mlkem768` parser. Unknown versions, suites, truncated fields
  and bad base64 are rejected.
- `SecretBytes` and the key types are `mlock`ed, zeroized on drop, print as
  redacted, and are not `Clone`.
- 35 tests pass; clippy and formatting are clean.

## 0.1.0 — 2026-12-11

M0 complete: the workspace exists and the gates are green.

- Rust 1.100.1 pinned in `rust-toolchain.toml`, with `clippy`, `rustfmt` and the
  `x86_64-unknown-linux-musl` target.
- Four crates: `lotus-core` (library), `lotusd` (daemon), `lotus` (CLI) and
  `lotus-verify` (standalone audit verifier).
- Workspace lints deny `unsafe_code`; release profile aborts on panic, enables
  overflow checks and strips symbols.
- CI stages for fmt, clippy, tests, dependency policy and advisories.
- `ui/index.html` placeholder using the provisional logo.
