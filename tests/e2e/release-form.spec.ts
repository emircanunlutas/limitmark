import { test, expect, type Page } from "@playwright/test";

async function fillRequest(page: Page) {
  await page.goto("/test-talep-et");
  await page.getByLabel("Adınız", { exact: true }).fill("Çağrı Öztürk");
  await page.getByLabel("E-posta adresiniz", { exact: true }).fill("qa@example.test");
  await page.getByLabel("Test etmek istediğiniz sistem", { exact: true }).fill("Hazırlık ortamı");
  await page.getByLabel("Testten ne öğrenmek istiyorsunuz?", { exact: true }).fill("Erişim davranışını öğrenmek istiyoruz.");
  await page.getByLabel("Test edilecek ortam", { exact: true }).selectOption("staging");
  await page.getByLabel("Henüz test yetkim yok / yetkimden emin değilim.", { exact: true }).check();
}

test("a fresh render gets a new token while client-side validation preserves its token", async ({ page }) => {
  await page.goto("/test-talep-et");
  const tokenField = page.locator('input[name="submissionToken"]');
  const firstToken = await tokenField.inputValue();
  expect(firstToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(tokenField).toHaveValue(firstToken);
  await page.reload();
  await expect(tokenField).not.toHaveValue(firstToken);
  expect(await tokenField.inputValue()).toMatch(/^[A-Za-z0-9_-]{43}$/);
});

test("maximum-length multiline text is accepted consistently by client and server", async ({ page }) => {
  await fillRequest(page);
  await page.getByLabel("Test etmek istediğiniz sistem", { exact: true }).fill("a".repeat(998) + "\nb");
  await page.getByLabel("Testten ne öğrenmek istiyorsunuz?", { exact: true }).fill("ç".repeat(1998) + "\nğ");
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page).toHaveURL("/test-talep-et/tesekkurler");
});

test("a failed submission transport preserves the form and permits retry", async ({ page }) => {
  await fillRequest(page);
  const submissionToken = await page.locator('input[name="submissionToken"]').inputValue();
  expect(submissionToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
  await page.route("**/api/public-inquiries", async (route) => {
    if (route.request().method() === "POST") await route.abort("failed");
    else await route.continue();
  });
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Gönderim sonucu belirsiz.");
  await expect(page.getByLabel("Adınız", { exact: true })).toHaveValue("Çağrı Öztürk");
  await expect(page.locator('input[name="submissionToken"]')).toHaveValue(submissionToken);
  await page.unroute("**/api/public-inquiries");
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page).toHaveURL("/test-talep-et/tesekkurler");
});

test("the response deadline releases a stalled form without submitting or accepting a late confirmation", async ({ page }) => {
  await page.clock.install();
  await fillRequest(page);
  const token = page.locator('input[name="submissionToken"]');
  const original = await token.inputValue();
  const submit = page.locator('form.request-form button[type="submit"]');
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  let posts = 0;
  await page.route("**/api/public-inquiries", async route => {
    posts++;
    await held;
    await route.fulfill({ status: 200, json: { kind: "persisted" } });
  });
  try {
    await submit.click();
    await expect.poll(() => posts).toBe(1);
    await expect(submit).toBeDisabled();
    await page.clock.fastForward(16_000);
    await expect(submit).toBeEnabled();
    await expect(page.getByRole("main").getByRole("alert")).toBeFocused();
  } finally {
    release();
  }
  await page.unrouteAll({ behavior: "wait" });
  await page.clock.fastForward(16_000);
  await expect(page.locator("#name")).toHaveValue("Çağrı Öztürk");
  await expect(token).toHaveValue(original);
  await expect(page.getByRole("heading", { name: "Talebinizi aldık." })).toHaveCount(0);
  expect(posts).toBe(1);
});

test("ambiguous submission keeps its identity and offers explicit draft restoration before retry", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await fillRequest(page);
  await page.locator(".form-extras summary").click();
  await page.locator("#protection").selectOption("using");
  await page.locator("#provider").fill("Örnek sağlayıcı");
  const token = page.locator('input[name="submissionToken"]');
  const original = await token.inputValue();
  const posts: string[] = [];
  await page.route("**/api/public-inquiries", async route => {
    posts.push(route.request().postData()!);
    if (posts.length === 1) return route.fulfill({ status: 202, json: { kind: "persisted" } });
    if (posts.length === 2) return route.fulfill({
      status: 400,
      json: { kind: "state", state: { errors: {}, submissionToken: "x".repeat(43) } },
    });
    await route.fulfill({ status: 200, json: { kind: "persisted" } });
  });
  const submit = page.getByRole("button", { name: "Talebi Gönder", exact: true });
  const alert = page.getByRole("main").getByRole("alert");
  await submit.click();
  await expect(alert).toBeFocused();
  await expect(alert).toContainText("Gönderim sonucu belirsiz.");
  await page.locator("#name").fill("Farklı Başvuru");
  await page.locator("#environment").selectOption("production");
  await page.locator("#protection").selectOption("none");
  await submit.click();
  await expect(alert).toBeFocused();
  await expect(page.locator("#name")).toHaveValue("Farklı Başvuru");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await alert.getByRole("button", { name: "İlk gönderimdeki bilgileri geri yükle" }).click();
  await expect(page.locator("#name")).toBeFocused();
  await expect(page.locator("#name")).toHaveValue("Çağrı Öztürk");
  await expect(page.locator("#environment")).toHaveValue("staging");
  await expect(page.locator("#provider")).toHaveValue("Örnek sağlayıcı");
  expect(posts).toHaveLength(1);
  await submit.click();
  await expect(alert).toBeFocused();
  await expect(alert).toContainText("Gönderim sonucu belirsiz.");
  await expect(token).toHaveValue(original);
  await submit.click();
  await expect(page.getByRole("heading", { name: "Talebinizi aldık." })).toBeVisible();
  expect(posts).toEqual([posts[0], posts[0], posts[0]]);
});

test("server validation without JavaScript retains valid entries for correction", async ({ browser, baseURL }) => {
  const context = await browser.newContext({ javaScriptEnabled: false, baseURL });
  const page = await context.newPage();
  await fillRequest(page);
  const submissionToken = await page.locator('input[name="submissionToken"]').inputValue();
  await page.getByLabel("E-posta adresiniz", { exact: true }).fill("invalid");
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Adınız", { exact: true })).toHaveValue("Çağrı Öztürk");
  await expect(page.getByLabel("Test etmek istediğiniz sistem", { exact: true })).toHaveValue("Hazırlık ortamı");
  await expect(page.locator('input[name="submissionToken"]')).toHaveValue(submissionToken);
  await page.getByLabel("E-posta adresiniz", { exact: true }).fill("qa@example.test");
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page).toHaveURL("/test-talep-et/tesekkurler");
  await context.close();
});

test("rapid duplicate clicks create only one in-flight submission", async ({ page }) => {
  await fillRequest(page);
  let posts = 0;
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/public-inquiries", async (route) => {
    if (route.request().method() === "POST") { posts++; await held; }
    await route.continue();
  });
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).dblclick();
  await expect(page.getByRole("button", { name: "Gönderiliyor…", exact: true })).toBeDisabled();
  expect(posts).toBeLessThanOrEqual(1);
  release();
  await expect(page).toHaveURL("/test-talep-et/tesekkurler");
  expect(posts).toBe(1);
});

test("a server validation response does not reset unrelated selects and radios", async ({ page }) => {
  await fillRequest(page);
  await page.route("**/api/public-inquiries", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    const body = route.request().postData()!;
    expect(body).toContain("environment=staging");
    await route.continue({ postData: body.replace("environment=staging", "environment=invalid-environment") });
  });
  await page.getByRole("button", { name: "Talebi Gönder", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Test edilecek ortam", { exact: true })).toHaveValue("staging");
  await expect(page.getByLabel("Henüz test yetkim yok / yetkimden emin değilim.", { exact: true })).toBeChecked();
});
