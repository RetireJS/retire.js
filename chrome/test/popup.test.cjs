const assert = require("node:assert/strict");
const { test } = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(
  path.join(__dirname, "../build/extension/js/popup.js"),
  "utf8",
);
function context(extra = {}) {
  const sandbox = vm.createContext({
    URL,
    document: {
      createElement: (tag) => ({
        tag, children: [],
        append(...children) { this.children.push(...children); },
        setAttribute(name, value) { this[name] = value; },
      }),
    },
    ...extra,
  });
  vm.runInContext(
    source.slice(0, source.indexOf("for (const [id, setting]")),
    sandbox,
  );
  return sandbox;
}

test("popup keeps resource outcomes distinct and orders actual advisory severities", () => {
  const sandbox = context();
  sandbox.data = {
    resources: [
      {
        url: "https://example.test/unknown.js",
        status: "complete",
        results: [],
      },
      {
        url: "https://example.test/error.js",
        status: "error",
        error: "Fetch failed",
        results: [],
      },
      {
        url: "https://example.test/pending.js",
        status: "scanning",
        results: [],
      },
      {
        url: "https://example.test/a.js",
        status: "complete",
        results: [
          {
            component: "a",
            version: "1",
            vulnerabilities: [{ severity: "low" }],
          },
          {
            component: "z",
            version: "2",
            vulnerabilities: [{ severity: "critical" }],
          },
          { component: "unrated", version: "3", vulnerabilities: [{}] },
        ],
      },
    ],
  };
  const rows = vm.runInContext("libraries(data)", sandbox);
  assert.equal(rows[0].component, "z");
  assert.equal(rows[1].component, "a");
  assert.equal(rows[2].component, "unrated");
  assert.equal(rows.filter((row) => row.unknown).length, 1);
  assert.equal(
    rows.find((row) => row.status === "error").error,
    "Fetch failed",
  );
  assert.equal(rows.find((row) => row.status === "scanning").unknown, false);
  assert.equal(
    vm.runInContext('severity({ severity: "unexpected" })', sandbox),
    "unknown",
  );
  assert.equal(
    vm.runInContext(
      'identifiers({identifiers:{summary:"omit",CVE:["CVE-2020-1234"],githubID:"GHSA-abcd"}}).join(" ")',
      sandbox,
    ),
    "CVE-2020-1234 GHSA-abcd",
  );
  assert.equal(
    sandbox.data.resources[3].results[0].url,
    undefined,
    "UI must not mutate raw export data",
  );
});

test("popup renders untrusted strings as text and permits only HTTP(S) advisory links", () => {
  const sandbox = context();
  for (const address of [
    "javascript:alert(1)",
    "data:text/html,test",
    "file:///tmp/test",
    "/relative",
    "not a URL",
  ]) {
    sandbox.address = address;
    assert.equal(vm.runInContext("safeLink(address)", sandbox), null);
  }
  sandbox.address = "https://example.test/<img>";
  const link = vm.runInContext("safeLink(address)", sandbox);
  assert.equal(link.textContent, sandbox.address);
  assert.equal(link.target, "_blank");
  assert.equal(link.rel, "noopener noreferrer");
  assert.equal(
    vm.runInContext(
      'element("p", "<script>alert(1)</script>").textContent',
      sandbox,
    ),
    "<script>alert(1)</script>",
  );
  assert.equal(source.includes("innerHTML"), false);
});

test("affected ranges handle numeric, prerelease and open-ended versions", () => {
  const sandbox = context();
  const run = (expression) => vm.runInContext(expression, sandbox);
  assert.ok(run('compareVersions("1.2.10", "1.2.9")') > 0);
  assert.ok(run('compareVersions("3.0.0", "3.0.0-rc.1")') > 0);
  assert.ok(run('compareVersions("3.0.0-rc.10", "3.0.0-rc.9")') > 0);
  assert.equal(run('compareVersions("1.0", "1.0.0")'), 0);
  assert.equal(run('affectedRange({below:"1.6.0"})'), "Affects versions below 1.6.0");
  assert.equal(run('affectedRange({atOrAbove:"1.3.0",below:"1.8.4"})'), "Affects 1.3.0 to below 1.8.4");
  assert.equal(run('affectedRange({atOrAbove:"2.0.0",below:"999.0.0"})'), "Affects 2.0.0 and later");
  assert.equal(run("affectedRange({})"), "Affects all versions");
});

test("rows name unmatched scripts after their file and keep the outcome as detail text", () => {
  const sandbox = context();
  sandbox.data = {
    resources: [
      { url: "https://example.test/js/checkout.js?v=2", status: "complete", results: [] },
      { url: "https://example.test/", status: "error", error: "HTTP 403", results: [] },
      { url: "https://example.test/a.js", status: "complete", results: [
        { component: "jquery", version: "1.12.4", vulnerabilities: [{ severity: "medium" }, { severity: "high" }] },
        { component: "react", version: "18.2.0", vulnerabilities: [] },
      ] },
    ],
  };
  const rows = vm.runInContext("libraries(data).map(l => [kind(l), displayName(l), rowDetail(l)])", sandbox);
  assert.deepEqual(JSON.parse(JSON.stringify(rows)), [
    ["vulnerable", "jquery", "1.12.4 · 2 advisories"],
    ["clean", "react", "18.2.0 · No known findings"],
    ["error", "example.test", "Scan failed"],
    ["unknown", "checkout.js", "Unidentified script"],
  ]);
  assert.equal(vm.runInContext("highest(libraries(data)[0])", sandbox), "high");
  assert.equal(vm.runInContext("rowDetail(libraries(data)[0], true)", sandbox), "1.12.4 · 2 advisories · a.js");
  assert.equal(vm.runInContext("rowDetail(libraries(data)[3], true)", sandbox), "Unidentified script · example.test");
  // A library identified before a later scan step failed is still listed, but not as fully checked.
  sandbox.data.resources[2].status = "error";
  assert.deepEqual(
    JSON.parse(JSON.stringify(vm.runInContext("libraries(data).filter(l => l.component === 'react').map(l => [kind(l), rowDetail(l)])", sandbox))),
    [["clean", "18.2.0 · Scan incomplete"]],
  );
});

test("search finds hidden unidentified scripts by URL only", () => {
  const sandbox = context();
  sandbox.data = {
    resources: [
      { url: "https://cdn.example.test/app/Checkout.js", status: "complete", results: [] },
      {
        url: "https://cdn.example.test/jquery.js",
        status: "complete",
        results: [{ component: "jquery", version: "1.0.0", vulnerabilities: [] }],
      },
    ],
  };
  const found = (query, showUnknown) =>
    Array.from(
      vm.runInContext(
        `libraries(data).filter((l) => matches(l, ${JSON.stringify(query)}, ${showUnknown})).map((l) => l.url.split("/").pop())`,
        sandbox,
      ),
    );
  assert.deepEqual(found("", false), ["jquery.js"]);
  assert.deepEqual(found("checkout", false), ["Checkout.js"]);
  assert.deepEqual(found("cdn.example", false), ["jquery.js", "Checkout.js"]);
  assert.deepEqual(found("unidentified", false), []);
  assert.deepEqual(found("unidentified", true), ["Checkout.js"]);
  assert.deepEqual(found("", true), ["jquery.js", "Checkout.js"]);
});

test("severity counts distinguish info from unrated and pills omit zero counts", () => {
  const sandbox = context();
  sandbox.findings = [
    { severity: "critical" }, { severity: "HIGH" }, { severity: "high" },
    { severity: "medium" }, { severity: "none" }, { severity: "info" },
    {}, { severity: "unexpected" },
  ];
  const counts = vm.runInContext("severityCounts(findings)", sandbox);
  assert.deepEqual(JSON.parse(JSON.stringify(counts)), {
    critical: 1, high: 2, medium: 1, low: 0, info: 2, unknown: 2,
  });
  const pills = vm.runInContext("severityBadges({ vulnerabilities: findings })", sandbox);
  assert.deepEqual(Array.from(pills.children, (p) => p.textContent), ["1 C", "2 H", "1 M", "2 I", "2 U"]);
  assert.equal(pills.children[1].title, "2 High");
  assert.equal(pills.children[1]["aria-label"], "2 High");
  assert.equal(vm.runInContext("severityBadges({ vulnerabilities: [], status: 'complete' }).textContent", sandbox), "No known findings");
});

test("popup messaging supports callback Chrome and promise browser APIs, including errors", async () => {
  const sandbox = context({
    chrome: {
      runtime: {
        sendMessage: (message, done) => done(message),
        lastError: null,
      },
    },
  });
  assert.equal(
    (
      await vm.runInContext(
        'extensionCall("runtime", "sendMessage", {type:"getSnapshot"})',
        sandbox,
      )
    ).type,
    "getSnapshot",
  );
  sandbox.chrome.runtime.lastError = { message: "Disconnected" };
  await assert.rejects(
    vm.runInContext('extensionCall("runtime", "sendMessage", {})', sandbox),
    /Disconnected/,
  );
  sandbox.browser = {
    runtime: { sendMessage: async () => ({ settings: { enabled: false } }) },
  };
  assert.equal(
    (
      await vm.runInContext(
        'extensionCall("runtime", "sendMessage", {})',
        sandbox,
      )
    ).settings.enabled,
    false,
  );
});

const plain = (node) => (typeof node === "string" ? node : (node.children || []).map(plain).join(""));
const tags = (node) => (typeof node === "string" ? [] : [node.tag, ...node.children.flatMap(tags)]);

test("advisory Markdown renders headings, lists, code and links as elements", () => {
  const sandbox = context();
  sandbox.text = "## Impact\nUse `eval` and **bold** at https://example.test/a.\n\n- one\n  more\n- two\n\n---\n```js\nx < 1\n```\n[doc](https://example.test/d) \\*plain\\*";
  const blocks = vm.runInContext("markdown(text)", sandbox).map(([node]) => node);
  assert.deepEqual(Array.from(blocks, (node) => node.tag), ["h4", "p", "ul", "hr", "pre", "p"]);
  assert.deepEqual(Array.from(tags(blocks[1])), ["p", "code", "strong", "a"]);
  assert.equal(blocks[2].children[0].children[0], "one more");
  assert.equal(blocks[4].children[0].textContent, "x < 1");
  assert.equal(blocks[5].children[0].href, "https://example.test/d");
  assert.equal(plain(blocks[5]).endsWith("*plain*"), true);
});

test("Markdown keeps markup as text and drops non-HTTP(S) links", () => {
  const sandbox = context();
  sandbox.text = '<details><summary>Sum</summary>\n<img src=x onerror=alert(1)> [x](javascript:alert(1)) [y](data:text/html,a)\n</details>';
  const blocks = vm.runInContext("markdown(text)", sandbox).map(([node]) => node);
  const all = blocks.flatMap(tags);
  assert.equal(all.includes("a"), false);
  assert.equal(all.includes("img"), false);
  assert.match(plain(blocks[1]), /<img src=x onerror=alert\(1\)> \[x\]\(javascript:alert\(1\)\)/);
  assert.equal(plain(blocks[0]), "Sum");
});

test("Markdown keeps numbering, code and wrapper-like text, and measures blocks by source offset", () => {
  const sandbox = context();
  const run = (text) => {
    sandbox.text = text;
    return vm.runInContext("markdown(text)", sandbox);
  };
  const blocks = run("1. a\n```sh\nx\n```\n\n2. b\n3. c");
  assert.deepEqual(Array.from(blocks, ([node]) => node.tag), ["ol", "pre", "ol"]);
  assert.equal(blocks[2][0].start, 2);
  assert.equal(blocks[0][1], 5, "first line only");
  assert.equal(blocks[1][1], 12, "closing fence is counted");
  assert.equal(run("```\na\n```js\nb\n```")[0][0].children[0].textContent, "a\n```js\nb");
  const split = run("p1\n- a");
  assert.deepEqual(Array.from(split, ([, length]) => length), [3, 4]);
  assert.equal(run("```{{#with x}}\ny\n```")[0][0].children[0].textContent, "{{#with x}}\ny");
  assert.equal(run("```html\n<details open ontoggle=alert(1)>\n```")[0][0].children[0].textContent, "<details open ontoggle=alert(1)>");
  assert.equal(run("Payload: `<details open ontoggle=1>` here")[0][0].children[1].textContent, "<details open ontoggle=1>");
  assert.equal(tags(run("/* a */")[0][0]).includes("em"), false);
  const quoted = run('<img src="https://a.test/x.png">')[0][0];
  assert.equal(quoted.children[1].href, "https://a.test/x.png");
  const label = run("[`f.ts:1`](https://a.test/f)")[0][0].children[0];
  assert.deepEqual(Array.from(tags(label)), ["a", "code"]);
  assert.doesNotThrow(() => run(String(123)));
  assert.doesNotThrow(() => vm.runInContext("description(String({}))", sandbox));
});

test("every repository advisory description renders quickly into nodes only", () => {
  const sandbox = context();
  const repository = JSON.parse(
    fs.readFileSync(path.join(__dirname, "../../repository/jsrepository-v6-combined.json"), "utf8"),
  );
  sandbox.texts = Object.values(repository.advisories).flatMap((library) =>
    (library.vulnerabilities || []).map((vulnerability) => vulnerability.details).filter(Boolean),
  );
  sandbox.texts.push("`".repeat(30000), "*a ".repeat(10000), "http://".repeat(4000), "[".repeat(30000), "_a".repeat(15000));
  for (const [lead, tail] of [["- ", "a\rb"], ["## ", "a\rb"], ["1.", "a\u2028b"]])
    sandbox.texts.push(lead + " \t".repeat(15000) + tail);
  const start = Date.now();
  const blocks = vm.runInContext("texts.map((text) => markdown(text))", sandbox);
  assert.ok(Date.now() - start < 2000);
  assert.ok(sandbox.texts.length > 400);
  for (const list of blocks)
    for (const [node, length] of list) {
      assert.equal(typeof node, "object");
      assert.equal(typeof length, "number");
      assert.ok(tags(node).every((tag) => typeof tag === "string"));
    }
});

test("descriptions over 800 characters collapse behind Read more", () => {
  const sandbox = context();
  const run = (expression) => vm.runInContext(expression, sandbox);
  assert.equal(run('description("short text").children.length'), 1);
  sandbox.text = Array.from({ length: 6 }, (_, i) => `${i}${"x".repeat(299)}`).join("\n\n");
  const box = run("description(text)");
  const [rest, button] = box.children.slice(-2);
  assert.equal(box.children.length, 4);
  assert.equal(rest.children.length, 4);
  assert.equal(rest.hidden, true);
  assert.equal(button.textContent, "Read more");
  assert.equal(button["aria-expanded"], "false");
  button.onclick();
  assert.equal(rest.hidden, false);
  assert.equal(button.textContent, "Show less");
  assert.equal(button["aria-expanded"], "true");
  assert.equal(run("description(text)").children.at(-2).hidden, false, "open state survives a re-render");
  button.onclick();
  assert.equal(rest.hidden, true);
  sandbox.text = "x".repeat(900);
  assert.equal(run("description(text)").children.length, 1, "a single block is always visible");
  const tags = () => run("description(text)").children.map((child) => child.tag);
  sandbox.text = `### Impact\n${"x".repeat(900)}\n\nmore`;
  assert.deepEqual(tags(), ["h4", "p", "div", "button"], "the text under a leading heading is visible");
  sandbox.text = `${"x".repeat(700)}\n\n### Impact\n${"x".repeat(900)}`;
  assert.deepEqual(tags(), ["p", "div", "button"], "a trailing heading moves behind Read more");
});
