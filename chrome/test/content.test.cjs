const assert = require("node:assert/strict");
const { test } = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

test("the page keeps the state the extension stores and ignores other senders", () => {
  const listeners = [];
  vm.runInNewContext(
    fs.readFileSync(path.join(__dirname, "../build/extension/js/content.js"), "utf8"),
    { chrome: { runtime: { id: "ext", onMessage: { addListener: (fn) => listeners.push(fn) } } } },
  );
  const send = (message, sender = { id: "ext" }) => {
    let response;
    listeners[0](message, sender, (value) => (response = value));
    return response;
  };
  assert.equal(send({ type: "restore" }), null);
  assert.equal(send({ type: "store", state: { scannedAt: "now" } }), true);
  assert.equal(send({ type: "store", state: { scannedAt: "forged" } }, { id: "other" }), undefined);
  assert.equal(send({ type: "store", state: { scannedAt: "forged" } }, { id: "ext", tab: { id: 1 } }), undefined);
  assert.equal(send({ type: "restore" }, { id: "ext", tab: { id: 1 } }), undefined);
  assert.deepEqual(send({ type: "restore" }), { scannedAt: "now" });
});
