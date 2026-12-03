// Proxy pools are managed locally; this fixture handles every API call and
// proves ordered selections are sent with upstream provider keys only.
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const { test } = require("node:test");
const { chromium, webkit } = require("playwright");

const assets = path.resolve(process.env.MAGPIE_ASSETS || path.join(__dirname, "../assets"));
const keyID = "upstream-key-1";
const keyName = "Primary upstream account key for the failover-sensitive service";
const routeName = "Primary route for the failover-sensitive service";
const provider = {
  id: "relay", name: "Relay", icon: "generic", chat: "https://relay.example.com/v1", responses: "", anthropic: "", catalog: "",
  models: [{ id: "chat", name: "Chat", on: true }], agents: [], fallback: [], headers: {}, key: { set: true, masked: "sk-…1234" },
  keyList: [{ id: keyID, name: keyName, masked: "sk-…1234", on: true, active: true }], proxy: "", accountProxies: {}, keyProxyPools: {},
};
function fixture(lang, records, initialPools = [], initialBindings = provider.keyProxyPools) {
  let pools = [...initialPools];
  const state = { agents: [], profiles: [], settings: { lang, theme: "light" } };
  const providerData = { providers: [{ ...provider, keyProxyPools: JSON.parse(JSON.stringify(initialBindings)) }], presets: [], excluded: [], gateway: { running: true, window: true } };
  return async (route) => {
    const req = route.request(), url = new URL(req.url()), json = (data, status = 200) => route.fulfill({ json: data, status });
    if (url.pathname === "/boot.js") return route.fulfill({ contentType: "text/javascript", body: `window.bootPrefs = {lang:${JSON.stringify(lang)},theme:"light",web:true};` });
    if (url.pathname === "/wails/runtime.js") return route.fulfill({ contentType: "text/javascript", body: "export const Window = {};" });
    if (url.pathname === "/api/state") return json(state);
    if (url.pathname === "/api/providers") return json(providerData);
    if (url.pathname === "/api/proxy-pools" && req.method() === "GET") return json({ pools });
    if (url.pathname === "/api/proxy-pools" && req.method() === "POST") {
      const body = req.postDataJSON(); records.push({ path: url.pathname, method: req.method(), body });
      const pool = { id: "pool-one", ...body, hasToken: !!body.token, testedAt: "", testOK: false, testLatencyMS: 0, usageCount: 0 };
      pools = [...pools, pool]; return json({ pool }, 201);
    }
    if (url.pathname === "/api/provider/save" && req.method() === "POST") {
      const body = req.postDataJSON(); records.push({ path: url.pathname, method: req.method(), body });
      providerData.providers[0] = { ...providerData.providers[0], keyProxyPools: body.keyProxyPools };
      return json(providerData);
    }
    if (url.pathname.startsWith("/api/")) return json({});
    const file = path.join(assets, url.pathname === "/" ? "index.html" : url.pathname);
    const contentType = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" }[path.extname(file)];
    return route.fulfill({ body: await fs.readFile(file), contentType });
  };
}

const words = {
  en: { tab: "Proxy pools", add: "Add pool", kind: "Forward proxy", save: "Save", test: "Test", name: "Name", endpoint: "Endpoint", saved: "pool saved" },
  zh: { tab: "代理池", add: "添加代理池", kind: "转发代理", save: "保存", test: "测试", name: "名称", endpoint: "接口地址", saved: "pool saved" },
  "zh-TW": { tab: "代理池", add: "新增代理池", kind: "轉送代理", save: "儲存", test: "測試", name: "名稱", endpoint: "端點位址", saved: "pool saved" },
  ja: { tab: "プロキシプール", add: "プールを追加", kind: "フォワードプロキシ", save: "保存", test: "テスト", name: "名前", endpoint: "エンドポイント", saved: "pool saved" },
  de: { tab: "Proxy-Pools", add: "Pool hinzufügen", kind: "Forward-Proxy", save: "Speichern", test: "Test", name: "Name", endpoint: "Endpunkt", saved: "pool saved" },
};

for (const engine of (process.env.BROWSER ? [process.env.BROWSER] : ["chromium", "webkit"])) {
  for (const lang of Object.keys(words)) {
    test(`${engine} ${lang}: opens proxy pools from a deep link`, async (t) => {
      const browser = await (engine === "webkit" ? webkit.launch() : chromium.launch({ channel: "chromium" }));
      t.after(() => browser.close());
      const page = await (await browser.newContext({ viewport: { width: 1000, height: 760 }, reducedMotion: "reduce" })).newPage();
      page.setDefaultTimeout(5000); page.setDefaultNavigationTimeout(60000);
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      await page.route("**/*", fixture(lang, []));
      await page.goto("http://magpie.test/?view=proxy-pools");
      await page.locator("#proxyPoolsList").waitFor();
      assert.equal(await page.locator('button[data-view="proxy-pools"]').getAttribute("aria-current"), "page");
      assert.deepEqual(errors, []);
    });

    test(`${engine} ${lang}: a late pool module cannot attach to a cancelled editor`, async (t) => {
      const browser = await (engine === "webkit" ? webkit.launch() : chromium.launch({ channel: "chromium" }));
      t.after(() => browser.close());
      const page = await (await browser.newContext({ viewport: { width: 1000, height: 760 }, reducedMotion: "reduce" })).newPage();
      page.setDefaultTimeout(5000); page.setDefaultNavigationTimeout(60000);
      const records = [], errors = [];
      let releaseModule, moduleStarted;
      const held = new Promise((resolve) => { releaseModule = resolve; });
      const started = new Promise((resolve) => { moduleStarted = resolve; });
      page.on("pageerror", (e) => errors.push(e.message));
      const serve = fixture(lang, records);
      await page.route("**/*", async (route) => {
        if (new URL(route.request().url()).pathname === "/pools.js") {
          moduleStarted();
          await held;
          return route.fulfill({ contentType: "text/javascript", body: await fs.readFile(path.join(assets, "pools.js")) });
        }
        return serve(route);
      });
      await page.goto("http://magpie.test/?view=providers");
      await page.locator(".row.provider", { hasText: "Relay" }).first().click();
      const advanced = page.locator(".editor details.advanced");
      await advanced.waitFor({ state: "attached" });
      if (!(await advanced.evaluate((e) => e.open))) await advanced.locator(":scope > summary").click();
      await started;
      await page.locator(".editor .bar button.ed-cancel").click();
      await page.locator(".editor").waitFor({ state: "detached" });
      releaseModule();
      await page.waitForFunction(() => typeof window.providerPoolPicker === "function");
      assert.deepEqual(errors, [], "the stale callback does not use the closed editor's draft");
      await page.locator(".row.provider", { hasText: "Relay" }).first().click();
      await page.locator(".provider-pool-picker").waitFor();
      assert.deepEqual(errors, []);
    });

    test(`${engine} ${lang}: create a pool and bind it to a provider key`, async (t) => {
    const browser = await (engine === "webkit" ? webkit.launch() : chromium.launch({ channel: "chromium" }));
    t.after(() => browser.close());
    const page = await (await browser.newContext({ viewport: { width: 1000, height: 760 }, reducedMotion: "reduce" })).newPage();
    page.setDefaultTimeout(5000); page.setDefaultNavigationTimeout(60000);
    const records = [], errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.route("**/*", fixture(lang, records));
    await page.goto("http://magpie.test/?view=proxy-pools");
    await page.locator('button[data-view="proxy-pools"]').click();
    const list = page.locator("#proxyPoolsList");
    await list.getByRole("button", { name: words[lang].add, exact: true }).click();
    // Choose a route type in the modal's tile picker, then fill the form.
    await page.locator("#modal .pool-tile[data-pool-kind='http']").click();
    await page.getByLabel(words[lang].name, { exact: true }).fill("Primary route");
    await page.getByLabel(words[lang].endpoint, { exact: true }).fill("@saved-proxy");
    await page.getByRole("button", { name: words[lang].save, exact: true }).click();
    await page.waitForFunction(() => document.querySelector("#proxyPoolsList")?.textContent.includes("Primary route"));
    assert.equal(records[0].body.endpoint, "@saved-proxy");
    assert(!("token" in records[0].body));

    await page.locator('button[data-view="providers"]').click();
    await page.locator(".row.provider", { hasText: "Relay" }).first().click();
    const advanced = page.locator(".editor details.advanced");
    await advanced.waitFor({ state: "attached" });
    if (!(await advanced.evaluate((e) => e.open))) await advanced.locator(":scope > summary").click();
    const poolPicker = page.locator(".provider-pool-picker");
    await poolPicker.waitFor();
    const add = poolPicker.getByRole("button", { name: words[lang].add, exact: true });
    await add.click();
    const option = page.locator(".proto-menu .pm-item", { hasText: "Primary route" });
    const bounds = await option.boundingBox();
    assert(bounds, "the newly created pool is available to the provider key");
    await page.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
    await poolPicker.getByText("Primary route", { exact: true }).waitFor();
    assert.equal(await page.locator(".proto-menu").count(), 0, "pool selection does not need an outside click");
    const saveProvider = page.locator(".editor .bar").getByRole("button", { name: words[lang].save, exact: true });
    const savedRequest = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/provider/save" && r.request().method() === "POST");
    await saveProvider.click();
    assert.deepEqual(errors, []);
    await savedRequest;
    const saved = records.find((r) => r.path === "/api/provider/save");
    assert(saved, "provider save request sent");
    assert.deepEqual(saved.body.keyProxyPools, { [keyID]: { poolIDs: ["pool-one"], allowLegacyFallback: false } });
    assert.deepEqual(errors, []);
    });

    test(`${engine} ${lang}: Cancel keeps the binding; Save clears its last pool`, async (t) => {
      const browser = await (engine === "webkit" ? webkit.launch() : chromium.launch({ channel: "chromium" }));
      t.after(() => browser.close());
      const page = await (await browser.newContext({ viewport: { width: 1000, height: 760 }, reducedMotion: "reduce" })).newPage();
      page.setDefaultTimeout(5000); page.setDefaultNavigationTimeout(60000);
      const records = [], errors = [];
      const initialPools = [{ id: "pool-one", name: routeName, kind: "http", endpoint: "@saved-proxy", enabled: true, hasToken: false }];
      const initialBindings = { [keyID]: { poolIDs: ["pool-one"], allowLegacyFallback: false } };
      page.on("pageerror", (e) => errors.push(e.message));
      await page.route("**/*", fixture(lang, records, initialPools, initialBindings));
      await page.goto("http://magpie.test/?view=providers");
      const openEditor = async () => {
        await page.locator(".row.provider", { hasText: "Relay" }).first().click();
        const advanced = page.locator(".editor details.advanced");
        await advanced.waitFor({ state: "attached" });
        if (!(await advanced.evaluate((e) => e.open))) await advanced.locator(":scope > summary").click();
        const picker = page.locator(".provider-pool-picker");
        await picker.waitFor();
        return picker;
      };
      let picker = await openEditor();
      await picker.locator(".provider-pool-entry button").last().click();
      await page.locator(".editor .bar button.ed-cancel").click();
      const discard = await page.evaluate(() => t("Discard"));
      await page.getByRole("alertdialog").getByRole("button", { name: discard, exact: true }).click();
      await page.locator(".editor").waitFor({ state: "detached" });
      assert.equal(records.some((r) => r.path === "/api/provider/save"), false, "Cancel does not save draft changes");

      picker = await openEditor();
      await picker.locator(".provider-pool-entry button").last().click();
      const savedRequest = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/provider/save" && r.request().method() === "POST");
      await page.locator(".editor .bar").getByRole("button", { name: words[lang].save, exact: true }).click();
      await savedRequest;
      const saved = records.find((r) => r.path === "/api/provider/save");
      assert.deepEqual(saved.body.keyProxyPools, {}, "the last removal sends an explicit empty binding map");

      picker = await openEditor();
      await page.waitForFunction((label) => [...document.querySelectorAll(".provider-pool-picker button")].some((b) => b.textContent.trim() === label && !b.disabled), words[lang].add);
      assert.equal(await picker.locator(".provider-pool-entry").count(), 0, "the saved clear is reflected when the editor reopens");
      assert.deepEqual(errors, []);
    });

    test(`${engine} ${lang}: adds a provider pool with one click`, async (t) => {
      const browser = await (engine === "webkit" ? webkit.launch() : chromium.launch({ channel: "chromium" }));
      t.after(() => browser.close());
      const page = await (await browser.newContext({ viewport: { width: 1000, height: 760 }, reducedMotion: "reduce" })).newPage();
      page.setDefaultTimeout(5000); page.setDefaultNavigationTimeout(60000);
      const records = [], errors = [];
      const secondRouteName = "Secondary route for the failover-sensitive service";
      const initialPools = [
        { id: "pool-one", name: routeName, kind: "http", endpoint: "@saved-proxy", enabled: true, hasToken: false, testedAt: "", testOK: false, testLatencyMS: 0, usageCount: 0 },
        { id: "pool-two", name: secondRouteName, kind: "http", endpoint: "@saved-proxy-two", enabled: true, hasToken: false, testedAt: "", testOK: false, testLatencyMS: 0, usageCount: 0 },
      ];
      page.on("pageerror", (e) => errors.push(e.message));
      await page.route("**/*", fixture(lang, records, initialPools));
      await page.goto("http://magpie.test/?view=proxy-pools");
      await page.locator('button[data-view="proxy-pools"]').click();
      const traffic = page.locator("#proxyTraffic");
      await traffic.waitFor();
      const sectionGap = await page.evaluate(() => {
        const traffic = document.querySelector("#proxyTraffic").getBoundingClientRect();
        const poolsHead = document.querySelector("#proxyPoolsList").previousElementSibling.getBoundingClientRect();
        return poolsHead.top - traffic.bottom;
      });
      assert(sectionGap >= 18, `traffic and Proxy pools sections need breathing room, got ${sectionGap}px`);
      await page.goto("http://magpie.test/?view=providers");
      await page.locator('button[data-view="providers"]').click();
      await page.locator(".row.provider", { hasText: "Relay" }).first().click();
      const advanced = page.locator(".editor details.advanced");
      await advanced.waitFor({ state: "attached" });
      if (!(await advanced.evaluate((e) => e.open))) await advanced.locator(":scope > summary").click();
      const poolPicker = page.locator(".provider-pool-picker");
      await poolPicker.waitFor();
      const fallback = poolPicker.locator('input[type="checkbox"]');
      assert.equal(await fallback.isVisible(), true, "the empty binding keeps its legacy-fallback toggle");
      const add = poolPicker.getByRole("button", { name: words[lang].add, exact: true });
      await page.waitForFunction((label) => [...document.querySelectorAll(".provider-pool-picker button")].some((b) => b.textContent.trim() === label && !b.disabled), words[lang].add);
      await poolPicker.getByText(lang === "en" ? "Existing proxy route" : ({ zh: "现有代理路线", "zh-TW": "現有代理路徑", ja: "既存のプロキシ経路", de: "Bestehende Proxy-Route" })[lang], { exact: true }).waitFor();

      await add.click();
      const option = page.locator(".proto-menu .pm-item", { hasText: routeName });
      const bounds = await option.boundingBox();
      assert(bounds, "the seeded pool is available in the Add pool menu");
      await page.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
      await poolPicker.getByText(routeName, { exact: true }).waitFor();
      assert.equal(await page.locator(".proto-menu").count(), 0, "one selection closes the menu without an outside click");

      const compactRows = async () => poolPicker.evaluate((root) => [...root.querySelectorAll(".provider-pool-entry")].map((entry) => {
        const caption = entry.querySelector(".sub").getBoundingClientRect();
        const firstAction = entry.querySelector("button").getBoundingClientRect();
        const row = entry.getBoundingClientRect();
        return { gap: firstAction.left - caption.right, overflows: entry.scrollWidth > entry.clientWidth, actionsFit: [...entry.querySelectorAll("button")].every((b) => {
          const r = b.getBoundingClientRect(); return r.left >= row.left - 1 && r.right <= row.right + 1;
        }) };
      }));
      let layout = await compactRows();
      assert(layout.every((row) => row.gap <= 8 && !row.overflows && row.actionsFit), `pool controls stay grouped at desktop width: ${JSON.stringify(layout)}`);
      await page.setViewportSize({ width: 420, height: 760 });
      layout = await compactRows();
      assert(layout.every((row) => row.gap <= 8 && !row.overflows && row.actionsFit), `pool controls stay grouped at mobile width: ${JSON.stringify(layout)}`);
      assert.equal(await poolPicker.evaluate((root) => root.scrollWidth > root.clientWidth), false, "the pool picker has no horizontal overflow");

      await page.setViewportSize({ width: 1000, height: 760 });
      await add.click();
      const nextOption = page.locator(".proto-menu .pm-item", { hasText: secondRouteName });
      const nextBounds = await nextOption.boundingBox();
      assert(nextBounds, "a second enabled pool is offered");
      await page.mouse.click(nextBounds.x + nextBounds.width / 2, nextBounds.y + nextBounds.height / 2);
      const entries = poolPicker.locator(".provider-pool-entry");
      await poolPicker.getByText(secondRouteName, { exact: true }).waitFor();
      assert.match(await entries.nth(0).innerText(), /Primary route/);
      assert.match(await entries.nth(1).innerText(), /Secondary route/);
      const moveDown = entries.nth(0).locator("button").nth(1);
      assert(await moveDown.getAttribute("aria-label"), "reorder action has an accessible name");
      await moveDown.click();
      assert.match(await entries.nth(0).innerText(), /Secondary route/);
      assert.match(await entries.nth(1).innerText(), /Primary route/);
      await entries.nth(0).locator("button").last().click();
      assert.equal(await poolPicker.getByText(secondRouteName, { exact: true }).count(), 0, "the reordered pool can be removed");

      await poolPicker.locator(".provider-pool-entry button").last().click();
      assert.equal(await poolPicker.getByText(routeName, { exact: true }).count(), 0, "the added pool can be removed");

      await add.click();
      const secondOption = page.locator(".proto-menu .pm-item", { hasText: routeName });
      const secondBounds = await secondOption.boundingBox();
      assert(secondBounds, "the removed pool is available to add again");
      await page.mouse.click(secondBounds.x + secondBounds.width / 2, secondBounds.y + secondBounds.height / 2);
      await poolPicker.getByText(routeName, { exact: true }).waitFor();
      const saveProvider = page.locator(".editor .bar").getByRole("button", { name: words[lang].save, exact: true });
      const savedRequest = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/provider/save" && r.request().method() === "POST");
      await saveProvider.click();
      await savedRequest;
      const saved = records.find((r) => r.path === "/api/provider/save");
      assert.deepEqual(saved?.body.keyProxyPools, { [keyID]: { poolIDs: ["pool-one"], allowLegacyFallback: false } });
      assert.deepEqual(errors, []);
    });
  }
}
