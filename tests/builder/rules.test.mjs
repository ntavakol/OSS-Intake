// Each rules.json rule flags its own example (the example tests/test_builder.py runs through the CLI), and
// nothing else in rules.json is malformed.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import * as b from "../../site/builder/builder.js";
import { ROOT, data, groups, rules } from "./helpers.mjs";

const fill = (a) => a.replaceAll("{out}", "out").replaceAll("{file}", "report.json");

for (const r of rules.rules) {
  test(`rule ${r.id} flags its example`, () => {
    const state = b.stateFromArgs(data, r.command, r.args.map(fill));
    assert.ok(b.problems(data, rules, state).some((p) => p.rule === r.id), JSON.stringify(state));
  });
}

for (const f of rules.fields) {
  test(`field ${f.dest} (${f.message}) accepts its valid and refuses its invalid examples`, () => {
    const o = b.optionsFor(data, f.command).find((x) => x.dest === f.dest);
    const v = (x) => (o.kind === "repeatable" ? [x] : x);
    for (const x of f.valid) assert.deepEqual(b.fieldErrors(o, v(x), { fields: [f] }, f.command), [], x);
    for (const x of f.invalid) assert.notDeepEqual(b.fieldErrors(o, v(x), { fields: [f] }, f.command), [], x);
  });
}

test("commands the CLI accepts (builder_accepted.json) get no problem from the builder", () => {
  // Found 9 Dec: --fail-on and --from-*-json were refused with --extension, --jetbrains-plugin and --browser,
  // which the CLI accepts. tests/test_builder.py runs the same commands through the CLI.
  const accepted = JSON.parse(readFileSync(join(ROOT, "tests", "fixtures", "builder_accepted.json"), "utf8"));
  for (const args of accepted.commands) {
    const state = b.stateFromArgs(data, "scan", args.map(fill));
    assert.deepEqual(b.problems(data, rules, state), [], args.join(" "));
  }
});

test("an unknown condition in rules.json is an error, not a silent no-match", () => {
  assert.throws(() => b.holds({ sett: "image" }, [], {}), /unknown condition/);
});

test("presets produce commands with no problems", () => {
  for (const p of groups.presets) {
    const state = { command: p.command, values: p.values };
    assert.deepEqual(b.problems(data, rules, state), [], p.name);
  }
});

test("invisible characters in a value are refused, as control and direction characters are", () => {
  // Audit (7 Nov): a value from a link could carry a zero-width character and look like a different value.
  const o = b.optionsFor(data, "scan").find((x) => x.dest === "out");
  for (const ch of ["​", "‌", "‍", "⁠", "﻿", "؜", "‮", "\n"]) {
    assert.notDeepEqual(b.fieldErrors(o, `rep${ch}orts`, rules, "scan"), [], JSON.stringify(ch));
  }
  assert.deepEqual(b.fieldErrors(o, "reports-café", rules, "scan"), []);
});
