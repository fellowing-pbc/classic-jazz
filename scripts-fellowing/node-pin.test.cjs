// Run with: node --test scripts-fellowing/
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

// The oldest Node 26 without CVE-2026-143945, memory corruption in JSON.parse.
const FIXED = "26.15.1";

const ROOT = path.join(__dirname, "..");
const read = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");

const atOrPast = (version, floor) => {
  const [a, b] = [version, floor].map((v) => v.split(".").map(Number));
  const differ = a.findIndex((part, i) => part !== b[i]);
  return differ === -1 || a[differ] > b[differ];
};

const pin = read(".node-version").trim();

test("the Node pin is an exact 26.x, at or past the fixed release", () => {
  assert.match(pin, /^26\.\d+\.\d+$/);
  assert.ok(atOrPast(pin, FIXED), `${pin} is older than ${FIXED}`);
});

test(".nvmrc matches .node-version", () => {
  assert.equal(read(".nvmrc").trim(), pin);
});

test("engines.node starts at the pin", () => {
  assert.equal(JSON.parse(read("package.json")).engines.node, `>=${pin}`);
});
