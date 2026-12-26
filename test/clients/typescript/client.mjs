// Connects to a Gatehouse with the OAuth support of the official TypeScript SDK. The variables and the steps are those of ../golang/main.go.
// SDK=1 takes the older package, which many programs still use. NODE_EXTRA_CA_CERTS names the certificate authority to trust.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";

const { MCP_URL, CLIENT_ID, BROWSER, REFRESH, STEP_UP_TOOL, DISCOVERY, SDK = "2" } = process.env;

const sdk =
  SDK === "1"
    ? {
        ...(await import("@modelcontextprotocol/sdk/client/index.js")),
        ...(await import("@modelcontextprotocol/sdk/client/streamableHttp.js")),
        ...(await import("@modelcontextprotocol/sdk/client/auth.js")),
        options: {},
        redirectHost: "localhost",
      }
    : { ...(await import("@modelcontextprotocol/client")), options: { versionNegotiation: { mode: "auto" } }, redirectHost: "127.0.0.1" };

const SECRET = new Set(["code", "code_verifier", "refresh_token", "client_secret", "client_assertion"]);
const describe = (form) =>
  `{${[...form]
    .map(([name, value]) => (SECRET.has(name) ? name : `${name}=${value}`))
    .sort()
    .join(" ")}}`;

// What the SDK sends to the authorization server, without what is secret, and which answers of the MCP endpoint ask for a token.
const seen = { life: 0, refreshes: 0 };
async function recordingFetch(input, init) {
  const url = new URL(input instanceof Request ? input.url : input);
  const response = await fetch(input, init);
  if (url.href === MCP_URL) {
    if (response.status === 401 || response.status === 403) console.log("got", response.status, response.headers.get("www-authenticate"));
    return response;
  }
  const form = init?.body instanceof URLSearchParams ? init.body : new URLSearchParams();
  const scheme = new Headers(init?.headers).get("authorization")?.split(" ")[0] ?? "none";
  console.log("sent", init?.method ?? "GET", url.pathname, describe(form), "authorization:", scheme, "->", response.status);
  if (form.has("grant_type") && response.ok) {
    const token = await response.clone().json();
    console.log(`got token: expires_in=${token.expires_in} scope="${token.scope}" refresh_token=${Boolean(token.refresh_token)}`);
    seen.life = token.expires_in;
    if (form.get("grant_type") === "refresh_token") seen.refreshes++;
  }
  return response;
}

// The callback is where the browser brings the answer of the authorization server.
let answer;
const server = createServer((request, response) => {
  const url = new URL(request.url, "http://localhost");
  if (url.pathname !== "/callback" || answer) {
    response.writeHead(404).end();
    return;
  }
  answer = url.searchParams;
  response.writeHead(200, { "content-type": "text/plain" }).end("You can close this window.\n");
});
server.listen(0, "127.0.0.1");
await once(server, "listening");

// The SDK leaves it to the program to keep all of this.
class Provider {
  opened = 0;
  #kept = {};
  redirectUrl = `http://${sdk.redirectHost}:${server.address().port}/callback`;
  clientMetadataUrl = CLIENT_ID;
  clientMetadata = {
    client_name: "TypeScript SDK",
    redirect_uris: [this.redirectUrl],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  };
  state = () => (this.#kept.state = randomBytes(16).toString("hex"));
  clientInformation = () => this.#kept.client;
  saveClientInformation = (value) => void (this.#kept.client = value);
  tokens = () => this.#kept.tokens;
  saveTokens = (value) => void (this.#kept.tokens = value);
  codeVerifier = () => this.#kept.verifier;
  saveCodeVerifier = (value) => void (this.#kept.verifier = value);
  discoveryState = () => this.#kept.discovery;
  saveDiscoveryState = (value) => void (this.#kept.discovery = value);
  invalidateCredentials = (what) => {
    console.log("the SDK throws away:", what);
    if (what === "all") this.#kept = {};
    else delete this.#kept[what];
  };

  async redirectToAuthorization(url) {
    this.opened++;
    answer = undefined;
    const browser = spawn(BROWSER, [url.href], { stdio: ["ignore", "inherit", "inherit"] });
    const [code] = await once(browser, "exit");
    if (code !== 0 || !answer) throw new Error("the person did not come back");
    if (answer.get("state") !== this.#kept.state) throw new Error("this is the answer to another request");
    if (answer.has("error")) throw new Error(`the authorization server says ${answer.get("error")}: ${answer.get("error_description")}`);
  }
}

const provider = new Provider();
const newTransport = () => new sdk.StreamableHTTPClientTransport(new URL(MCP_URL), { authProvider: provider, fetch: recordingFetch });

// The SDK stops with an UnauthorizedError when it has sent the person away. The program hands over the answer and tries again.
async function withPerson(transport, attempt) {
  try {
    return await attempt(transport());
  } catch (error) {
    if (!(error instanceof sdk.UnauthorizedError) || !answer) throw error;
    const got = answer;
    answer = undefined;
    await transport().finishAuth(SDK === "1" ? got.get("code") : got);
    return await attempt(null);
  }
}

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

let client;
let transport = newTransport();
async function call(name, args = {}) {
  const result = await withPerson(
    () => transport,
    () => client.callTool({ name, arguments: args }),
  );
  const text = result.content.map((part) => part.text ?? "").join("");
  expect(!result.isError, `${name}: ${text}`);
  return { text, client: result.structuredContent?.client_id };
}
async function whoami(step) {
  const { text, client } = await call("whoami");
  expect(client === CLIENT_ID, `${step}: the server takes us for ${client}`);
  console.log(`ok ${step}: ${text}`);
}

async function run() {
  const connect = async (first) => {
    transport = first ?? newTransport(); // one that has failed cannot start again
    client = new sdk.Client({ name: "typescript-sdk-check", version: "1" }, sdk.options);
    await client.connect(transport);
  };
  await withPerson(() => transport, connect);
  const { name, version } = client.getServerVersion();
  console.log(`ok connect: ${name} ${version}, MCP ${transport.protocolVersion}`);

  const names = (await client.listTools()).tools.map((tool) => tool.name);
  expect(names.includes("whoami"), `whoami is not among the tools ${names}`);
  console.log("ok list tools:", names.join(" "));
  await whoami("whoami");
  expect(provider.opened === 1, `the browser was opened ${provider.opened} times`);

  if (REFRESH === "yes") {
    const before = seen.refreshes;
    await sleep((seen.life + 7) * 1000); // the server allows clocks to differ by 5 seconds
    await whoami("refresh");
    expect(
      seen.refreshes > before && provider.opened === 1,
      `refresh: ${seen.refreshes - before} refreshes, and the browser was opened ${provider.opened} times`,
    );
  }
  if (STEP_UP_TOOL) {
    let [name, args] = [STEP_UP_TOOL, {}];
    if (DISCOVERY === "yes") {
      // The tool is not in the list, but can be found.
      const { text } = await call("tool_search", { query: name });
      expect(!names.includes(name) && text.includes(name), `search: the tools are ${names}, and ${name} is found with ${text}`);
      console.log("ok search: finds", name);
      [name, args] = ["tool_invoke", { tool: name, arguments: {} }];
    }
    const { text } = await call(name, args);
    expect(provider.opened === 2, `step-up: the browser was opened ${provider.opened} times`);
    console.log("ok step-up:", text);
  }
  await client.close();
}

const patience = setTimeout(() => {
  console.log("FAILED this takes too long");
  process.exit(1);
}, 240_000);
try {
  await run();
} catch (error) {
  console.log("FAILED", error.name, error.message);
  process.exitCode = 1;
} finally {
  clearTimeout(patience);
  server.close();
}
