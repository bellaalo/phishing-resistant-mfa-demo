import { expect, test, type CDPSession } from "@playwright/test";

test("phone width does not overflow the signed-out page", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.getByTestId("banner")).toContainText("Reference demo");
  await expect(page.getByTestId("create-account")).toBeVisible();
  await expect(page.getByTestId("policy")).toContainText("required");
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
  );
  expect(overflow).toBe(false);
});

test("register, sign in, and recover with a virtual passkey", async ({ page }) => {
  const client = await page.context().newCDPSession(page);
  await client.send("WebAuthn.enable");
  const first = await addAuthenticator(client, "internal");
  const username = `ada${Date.now().toString().slice(-7)}`;

  await page.goto("/");
  await expect(page.getByTestId("banner")).toContainText("not a production identity provider");
  await page.getByTestId("create-account").click();
  await page.getByTestId("username").fill(username);
  await page.getByTestId("display-name").fill("Ada Lovelace");
  await page.getByTestId("submit-register").click();

  await expect(page.getByTestId("recovery-codes")).toBeVisible();
  const code = (await page.getByTestId("recovery-code").first().innerText()).trim();
  expect(code).toMatch(/^[a-z2-9]{4}(-[a-z2-9]{4}){3}$/);
  await page.getByTestId("codes-ack").check();
  await page.getByTestId("codes-continue").click();

  await expect(page.getByTestId("dashboard")).toBeVisible();
  await expect(page.getByTestId("authenticator")).toHaveCount(1);
  await expect(page.getByTestId("assurance")).toContainText("User verification was required");

  await page.getByTestId("sign-out").click();
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await page.getByTestId("sign-in").click();
  await expect(page.getByTestId("dashboard")).toBeVisible();
  await expect(page.locator("#dash-name")).toHaveText("Ada Lovelace");

  await page.getByTestId("sign-out").click();
  await client.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: first });
  await addAuthenticator(client, "usb");

  await page.getByTestId("recover-link").click();
  await page.getByTestId("recover-username").fill(username);
  await page.getByTestId("recover-code").fill(code);
  await page.getByTestId("recover-submit").click();
  await expect(page.getByTestId("codes-title")).toContainText("replacement");
  await page.getByTestId("codes-ack").check();
  await page.getByTestId("codes-continue").click();
  await expect(page.getByTestId("dashboard")).toBeVisible();
  await expect(page.getByTestId("authenticator")).toHaveCount(2);
});

async function addAuthenticator(client: CDPSession, transport: "internal" | "usb"): Promise<string> {
  const added = (await client.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport,
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  })) as { authenticatorId: string };
  return added.authenticatorId;
}
