#!/usr/bin/env node
// Static UI contract checks. This catches the common blank-page failure where
// app.js wires an element id that index.html no longer has.
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");
const js = readFileSync(new URL("../ui/app.js", import.meta.url), "utf8");

const ids = new Map();
for (const match of html.matchAll(/\bid="([^"]+)"/g)) {
  ids.set(match[1], (ids.get(match[1]) || 0) + 1);
}
const duplicates = [...ids].filter(([, count]) => count > 1).map(([id]) => id);
if (duplicates.length) {
  console.error(`duplicate ids: ${duplicates.join(", ")}`);
  process.exit(1);
}

const referenced = new Set();
for (const match of js.matchAll(/\bel\("([^"]+)"\)/g)) referenced.add(match[1]);
for (const match of js.matchAll(/getElementById\("([^"]+)"\)/g)) referenced.add(match[1]);
const optionalLegacy = new Set(["item-count"]);
const missing = [...referenced].filter((id) => !ids.has(id) && !optionalLegacy.has(id)).sort();
if (missing.length) {
  console.error(`app.js references missing ids: ${missing.join(", ")}`);
  process.exit(1);
}

const required = [
  "group-sheet",
  "group-credential-groups-available",
  "group-agents-available",
  "group-asset-groups-available",
  "group-access-preview",
  "group-new-credential-group",
  "group-new-asset-group",
  "event-filter",
];
const absentRequired = required.filter((id) => !ids.has(id));
if (absentRequired.length) {
  console.error(`required ids missing: ${absentRequired.join(", ")}`);
  process.exit(1);
}
const removed = ["group-items-available", "group-assets-available"];
const presentRemoved = removed.filter((id) => ids.has(id));
if (presentRemoved.length) {
  console.error(`retired group lists are still present: ${presentRemoved.join(", ")}`);
  process.exit(1);
}

console.log(`ui-smoke: ${ids.size} unique ids, ${referenced.size} wired ids, contract ok`);
