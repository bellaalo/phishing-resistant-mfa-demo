import { fileURLToPath } from "node:url";
import { createApp } from "./app.js";
import { configFromEnv } from "./config.js";
import { createStore } from "./store.js";

const config = configFromEnv();
const dataPath = process.env.DATA_PATH === "" ? undefined : (process.env.DATA_PATH ?? defaultDataPath());
const store = createStore(dataPath);
const app = createApp({ config, store });
const port = Number(process.env.PORT ?? 3000);

app.listen(port, () => {
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      source: "passkey-reference",
      kind: "listening",
      detail: `demo relying party on ${config.origin} (rpId ${config.rpId})`,
      port,
      persistent: Boolean(dataPath),
    }),
  );
});

function defaultDataPath(): string {
  return fileURLToPath(new URL("../data/store.json", import.meta.url));
}
