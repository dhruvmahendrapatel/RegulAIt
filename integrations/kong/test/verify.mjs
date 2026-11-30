#!/usr/bin/env node
/**
 * THE PINNED-CONTAINER VERIFICATION M-043 DEMANDS.
 *
 * Two proxy adapters shipped from this repository without one. The Envoy one
 * failed OPEN on deny — a refusal admitted by a deployment that believed it was
 * governed — and the Kong one could not run at all. Both were reviewed. Review
 * found neither. A single run would have found both in seconds, and that is the
 * entire argument for this file existing.
 *
 * WHAT IT ASSERTS, and why each one is not the obvious thing:
 *
 *   - ALLOW reaches the upstream. Table stakes, and the control for the rest:
 *     without it, "zero upstream calls" is satisfied by a broken route.
 *   - DENY, APPROVAL_REQUIRED, and a DEAD PDP each leave the upstream count
 *     UNCHANGED. Checking the client's status code is not enough — a 403
 *     rendered after the upstream already ran looks identical from the client
 *     side, and that is precisely the shape of the bug that shipped.
 *   - A FORGED `x-regulait-subject` is REFUSED. The first version of this
 *     adapter preferred that header over the authenticated consumer, so anyone
 *     who could reach the route could be authorized as anyone. The test sends
 *     a header naming a DIFFERENT, MORE-ENTITLED user — once per case spelling,
 *     twice in one request (AER-026: duplicate headers), and from the entitled
 *     consumer too — and requires every one to be refused with its own reason
 *     and zero upstream calls.
 *   - THE IDENTITIES THE PLUGIN MUST REFUSE BEFORE ASKING (AER-026): a consumer
 *     with no `custom_id`, one whose `custom_id` is an email rather than a user
 *     id, one mapped to a UUID nobody has, and one mapped to a DEACTIVATED user
 *     whose grant survives. Plus a subject header on a request with no
 *     credential, on a plain route (key-auth refuses first) and on a route
 *     whose key-auth has an `anonymous` fallback mapped to a REAL, ENTITLED user
 *     of its own — the shape in which "no credential" still produces a
 *     consumer, and in which only the credential check can be what refuses.
 *   - ONLY THE FIVE PROTOCOL HEADERS ARE REFUSED: the documented client
 *     headers (`x-regulait-project-id`, `x-regulait-agent-id`) reach the
 *     upstream untouched, and a request with more headers than the plugin's
 *     scan reads is refused rather than half-read.
 *   - THE LEDGER KEEPS THE KONG CONSUMER beside the resolved subject (AER-026),
 *     read back from the PDP's own audit rows.
 *
 * Requires: docker, a built gateway, and a Postgres. Run by
 * .github/workflows/integrations.yml, which pins the Kong and Postgres images
 * by DIGEST (AER-034) and logs the digests the job ran against.
 */
import { execFileSync, execSync, spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign as cryptoSign } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");

const KONG_IMAGE = process.env.KONG_IMAGE ?? "kong:3.6";
// The five names the plugin refuses on a request (handler.lua). Every other
// `x-regulait-*` header is client traffic and passes through.
const PROTOCOL_HEADERS = [
  "x-regulait-subject", "x-regulait-server-id", "x-regulait-tool",
  "x-regulait-decision", "x-regulait-reason",
];
// A data key generated for THIS run. The gateway refuses to boot a deployed mode
// (REGULAIT_DEPLOY_MODE=hosted, which the PDP client's environment needs) on the
// published dev-default key, and it is right to: a fixed key is not a secret.
const DATA_KEY = randomBytes(32).toString("hex");
const PG = process.env.E2E_PG ?? "postgres://regulait:regulait@localhost:5432";

/**
 * EVERYTHING THIS RUN CREATES IS NAMED AFTER THIS RUN, AND ONLY WHAT THIS RUN
 * CREATED IS EVER DESTROYED (AER-033).
 *
 * The previous version used one database name, one container name and three
 * fixed ports, and began by `DROP DATABASE … WITH (FORCE)` and `docker rm -f`
 * on those names. Two runs on one machine — a developer's and a CI job's, or
 * two pull requests on one runner — therefore destroyed each other's state
 * mid-flight, and the harness would destroy an unrelated database or container
 * that merely shared the name. A run id now derives the database, the
 * container, the ports and the bootstrap token; nothing is removed at start;
 * and teardown re-checks, through the daemon and through Postgres, that the
 * thing it is about to remove carries THIS run's mark before it touches it.
 */
const RUN_ID = (process.env.KONG_E2E_RUN_ID ?? randomBytes(4).toString("hex"))
  .toLowerCase()
  .replace(/[^a-z0-9]/g, "")
  .slice(0, 16);
if (!RUN_ID) throw new Error("KONG_E2E_RUN_ID must contain at least one letter or digit");
const DB = `regulait_kong_e2e_${RUN_ID}`;
const DB_MARK = `regulait-kong-e2e run ${RUN_ID}`;
const CONTAINER = `regulait-kong-e2e-${RUN_ID}`;
const RUN_LABEL = "regulait.kong-e2e.run";
// A per-run bootstrap token: it is an administrator credential for the gateway
// this harness starts, and a fixed, checked-in value was one anyone on the
// machine could use for as long as the run lasted.
const BOOT = `kong-e2e-${randomBytes(16).toString("hex")}`;
// The ports come from the run id too, then are checked free (and, if not, the
// next free one in the same band is taken) — an operator may still pin any of
// them through the environment. The band stops BELOW the kernel's ephemeral
// range (Linux default 32768-60999): a port chosen there can be taken, between
// the probe and the real bind, by any outbound connection's local port — the
// seed's own Postgres socket did exactly that in CI (EADDRINUSE on the
// gateway). The probe binds 0.0.0.0, the address the gateway, the upstream
// and Kong's published port actually bind, so a loopback-only probe cannot
// pass a port a wildcard listener already holds.
let GATEWAY_PORT = 0;
let UPSTREAM_PORT = 0;
let KONG_PROXY_PORT = 0;
// ADR-0188 S7: the gateway's issuer (REGULAIT_PUBLIC_URL), which the plugin's
// self token and DPoP proofs name. Kong reaches the gateway at
// host.docker.internal, so this is deliberately NOT the address the plugin
// dials (`pdp_url`): it is the name the gateway knows itself by.
let ISSUER = "";
// the environment the PDP client's identity is allowed in (the gateway's deploy mode)
const DEPLOY_MODE = "hosted";
const PORT_BAND_LOW = 20000;
const PORT_BAND_SIZE = 12000; // 20000-31999
const derivedPort = (salt) =>
  PORT_BAND_LOW + (parseInt(createHash("sha256").update(`${RUN_ID}:${salt}`).digest("hex").slice(0, 8), 16) % PORT_BAND_SIZE);
const probePort = (port) =>
  new Promise((resolve) => {
    const probe = createServer();
    probe.once("error", () => resolve(false));
    probe.listen(port, "0.0.0.0", () => probe.close(() => resolve(true)));
  });
const freePort = async (preferred, taken) => {
  for (let i = 0; i < 200; i++) {
    const port = PORT_BAND_LOW + ((preferred - PORT_BAND_LOW + i) % PORT_BAND_SIZE);
    if (!taken.has(port) && (await probePort(port))) return port;
  }
  throw new Error(`no free port in ${PORT_BAND_LOW}-${PORT_BAND_LOW + PORT_BAND_SIZE - 1} near ${preferred}`);
};

/**
 * What this run has created so far — recorded only AFTER each creation
 * succeeded, so teardown (from `finally` or from a signal) removes exactly
 * those things and nothing that happened to share a name.
 */
const created = {
  db: false,
  container: null, // the container ID the daemon returned, not the name
  // ADR-0188 S7: the PDP client is a workload identity, revoked at teardown
  pdpIdentityId: null,
  base: null,
  boot: null,
  scratchDir: null,
  secretDir: null,
  receiptKeyDir: null,
  installSecretsDir: null,
};

/**
 * ONCE TEARDOWN HAS BEGUN, NOTHING NEW IS CREATED (AER-033). A signal can
 * arrive while main() is parked on an await; teardown then runs, and main()
 * may resume during one of teardown's own awaits. Every creation step calls
 * this first, so a resumed main() throws instead of starting a container or
 * a database that the teardown already in progress has gone past.
 */
let aborting = false;
const beforeCreating = (what) => {
  if (aborting) throw new Error(`teardown has begun — not creating ${what}`);
};

const failures = [];
const check = (name, ok, detail = "") => {
  if (ok) console.log(`  PASS  ${name}`);
  else {
    console.error(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`);
    failures.push(name);
  }
};

const sh = (cmd, args, opts = {}) =>
  execFileSync(cmd, args, { encoding: "utf8", stdio: "pipe", ...opts });

// ---- ADR-0188 S7: identity_manage setup calls, step-up off for exactly those calls ----
//
// Creating, binding and revoking the PDP client's identity is an `identity_manage` action, which needs a
// step-up. The bootstrap credential passes one only until a real admin with a step-up method exists, and the
// demo seed makes one, so these calls would be refused 403 `step_up_required`. The harness owns this scratch
// database: it turns step-up OFF around exactly these calls, through its own psql connection, and puts the
// previous value back in a finally. Nothing else the harness does runs relaxed.
const psqlScalar = (sql) =>
  execFileSync("psql", [`${PG}/${DB}`, "-v", "ON_ERROR_STOP=1", "-tAc", sql], { encoding: "utf8", stdio: "pipe" }).trim();
async function withStepUpOff(call) {
  const prior = psqlScalar("SELECT step_up_mode FROM org_settings WHERE id = 'singleton'");
  if (!/^[a-z_]+$/.test(prior)) throw new Error(`unexpected step_up_mode '${prior.slice(0, 40)}'`);
  psqlScalar("UPDATE org_settings SET step_up_mode = 'off' WHERE id = 'singleton'");
  try {
    return await call();
  } finally {
    psqlScalar(`UPDATE org_settings SET step_up_mode = '${prior}' WHERE id = 'singleton'`);
  }
}

// ADR-0250 (S-04): minting a grant is a `settings_relax` step-up too, refused to the bootstrap credential for the
// same reason. The harness's grant mints run under the same switch, and a mint that still fails stops the run here
// instead of surfacing later as a vacuous case.
async function mintGrant(base, payload, headers) {
  const r = await withStepUpOff(() => api("POST", `${base}/v1/grants/tools`, payload, headers));
  if (r.status !== 201 && r.status !== 409) throw new Error(`grant mint failed ${r.status}: ${JSON.stringify(r.json).slice(0, 200)}`);
  return r;
}

// ---- ADR-0188 S7: the PDP client's credential, exercised from OUTSIDE Kong ----
//
// The plugin asks with its own key's DPoP-bound self token. When the Kong run
// fails, "Kong could not authenticate" has two very different causes: the
// gateway refusing a correct client, or the plugin building a wrong one. This
// control takes the SAME key through the SAME protocol from Node (nothing but
// node:crypto), step by step, and names the step that failed. It prints status
// codes and the gateway's error codes only: never a key, a token or a proof.
const b64u = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
const jws = (privateKey, header, payload) => {
  const input = `${b64u(header)}.${b64u(payload)}`;
  return `${input}.${cryptoSign(null, Buffer.from(input), privateKey).toString("base64url")}`;
};
async function pdpClientControl(base, issuer, privateKey, jwk) {
  const jkt = createHash("sha256").update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })).digest("base64url");
  const clientId = `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${jkt}`;
  const now = () => Math.floor(Date.now() / 1000);
  const proof = (htm, htu, extra = {}) =>
    jws(privateKey, { alg: "EdDSA", typ: "dpop+jwt", jwk }, { htm, htu, iat: now(), jti: randomUUID(), ...extra });
  const tokenRequest = (nonce) => {
    const iat = now();
    const assertion = jws(privateKey, { alg: "EdDSA", kid: jkt }, {
      iss: clientId, sub: clientId, aud: `${issuer}/oauth/token`, jti: randomUUID(), iat, exp: iat + 60,
    });
    return fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: proof("POST", `${issuer}/oauth/token`, nonce ? { nonce } : {}),
      },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        resource: `${issuer}/v1/authz/check`,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: assertion,
      }).toString(),
    });
  };
  const errOf = async (res) => {
    const j = await res.json().catch(() => ({}));
    // the provider's error_description names the failure class; it never carries key material
    return `${res.status} ${j.error ?? ""}${j.error_code ? `/${j.error_code}` : ""}${j.code ? `/${j.code}` : ""}${j.error_description ? ` (${String(j.error_description).slice(0, 120)})` : ""}`;
  };
  const steps = [];
  let res = await tokenRequest(null);
  let nonce = res.headers.get("dpop-nonce");
  steps.push(`token without nonce: ${res.status === 200 ? "200" : await errOf(res.clone())}${nonce ? " (nonce offered)" : ""}`);
  if (res.status !== 200) {
    res = await tokenRequest(nonce);
    steps.push(`token with nonce: ${res.status === 200 ? "200" : await errOf(res.clone())}`);
  }
  if (res.status !== 200) return { ok: false, steps };
  const token = (await res.json()).access_token;
  const ath = createHash("sha256").update(token).digest("base64url");
  const ask = await fetch(`${base}/v1/authz/check`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `DPoP ${token}`,
      dpop: proof("POST", `${issuer}/v1/authz/check`, { ath, ...(nonce ? { nonce } : {}) }),
    },
    body: JSON.stringify({ userId: randomUUID(), serverId: randomUUID(), toolName: "kong-e2e-control" }),
  });
  // any answer the PDP decided (200, or a 4xx about the QUESTION) shows the credential was accepted;
  // a 401 is the credential refused
  steps.push(`check: ${ask.status === 200 ? "200" : await errOf(ask)}`);
  return { ok: ask.status !== 401 && ask.status !== 403 && ask.status < 500, steps };
}

/**
 * BOTH STREAMS, COMBINED. `execFileSync` with `stdio: "pipe"` returns stdout
 * ONLY — and `docker logs` writes the container's stderr to stderr, which is
 * where every Kong startup error goes. The first diagnostic pass reported
 * "(no stdout)" for a container that had plenty to say, and the missing output
 * was discarded by the helper meant to surface it. Merging the streams in the
 * shell is the fix; reading `e.stderr` on throw only covers the failure path.
 */
const shBoth = (line) => {
  try {
    return execSync(`${line} 2>&1`, { encoding: "utf8" });
  } catch (e) {
    return String(e.stdout ?? "") + String(e.stderr ?? "") || `(command failed: ${line})`;
  }
};

async function waitFor(fn, ms, what) {
  const deadline = Date.now() + ms;
  for (;;) {
    try {
      if (await fn()) return;
    } catch {
      /* not yet */
    }
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 400));
  }
}

const api = async (method, url, body, headers = {}) => {
  const res = await fetch(url, {
    method,
    headers: { "content-type": "application/json", ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json };
};

const upstreamCount = async () =>
  (await api("GET", `http://127.0.0.1:${UPSTREAM_PORT}/__count`)).json.count;
const upstreamLast = async () =>
  (await api("GET", `http://127.0.0.1:${UPSTREAM_PORT}/__last`)).json.last;
const upstreamReset = () => api("GET", `http://127.0.0.1:${UPSTREAM_PORT}/__reset`);

/**
 * A REQUEST WRITTEN BY HAND, for the cases `fetch` cannot express. The Fetch
 * spec folds two values of one header into one comma-joined line, and Node's
 * client normalises header-name case, so neither can send what an attacker
 * can: the same protocol header twice, in two spellings, on two lines. The
 * socket can. `Connection: close` so Kong ends the exchange and the whole
 * response is what arrives before the close.
 */
const rawRequest = (port, pathname, headerLines) =>
  new Promise((resolve, reject) => {
    const sock = connect(port, "127.0.0.1");
    let buf = "";
    sock.on("connect", () => {
      sock.write(
        `GET ${pathname} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n` +
          headerLines.map((l) => `${l}\r\n`).join("") +
          "\r\n",
      );
    });
    sock.on("data", (d) => (buf += d));
    sock.on("error", reject);
    sock.on("close", () => {
      const head = buf.split("\r\n\r\n")[0] ?? "";
      const [statusLine, ...lines] = head.split("\r\n");
      const headers = {};
      for (const line of lines) {
        const i = line.indexOf(":");
        if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
      }
      resolve({ status: Number((statusLine ?? "").split(" ")[1]), headers });
    });
  });

/**
 * A READ OF THE KEY'S HOST LOCATION AS SOMEBODY ELSE (AER-033). Mode bits are
 * an intention; this is the test. `nobody` via passwordless sudo is what a CI
 * runner has; `setpriv` is what a root shell has. A mechanism that cannot
 * switch identity here (sudo wanting a password, setpriv without privilege)
 * says so rather than reporting the file unreadable.
 */
const readAsNonRunner = (file) => {
  for (const [cmd, args] of [
    ["sudo", ["-n", "-u", "nobody", "--", "cat", file]],
    ["setpriv", ["--reuid=65534", "--regid=65534", "--clear-groups", "--", "cat", file]],
  ]) {
    try {
      const output = execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      return { mechanism: cmd, readable: true, output };
    } catch (e) {
      if (e.code === "ENOENT") continue; // not installed
      const stderr = String(e.stderr ?? "");
      if (/permission denied/i.test(stderr)) return { mechanism: cmd, readable: false, output: stderr };
      // this mechanism could not become another user; try the next
    }
  }
  return { mechanism: null, readable: null, output: "" };
};

/**
 * THE VALUES KONG'S DECLARATIVE LOADER REQUIRES TO BE UNIQUE, read back from
 * the config this file generates: consumer `username`, `id` and `custom_id`;
 * key-auth `key`; service and route `name`; and one instance of a plugin per
 * route. A repeat is a config Kong 3.6 refuses to load ("uniqueness
 * violation"), and from the outside that looks only like a container that
 * never came up. A line reader is enough because the input is this file's own
 * template, whose shape is fixed above; it is a pre-flight, not a YAML parser.
 */
function declarativeCollisions(text) {
  const counts = new Map();
  const note = (field, value) => {
    const k = `${field} '${value}'`;
    counts.set(k, (counts.get(k) ?? 0) + 1);
  };
  let section = null;
  let plugin = null;
  const closePlugin = () => {
    if (plugin) note("plugin on route", `${plugin.name}@${plugin.route ?? "(global)"}`);
    plugin = null;
  };
  for (const line of text.split("\n")) {
    if (/^\s*(#|$)/.test(line)) continue;
    const top = line.match(/^([a-z_]+):/);
    if (top) {
      closePlugin();
      section = top[1];
      continue;
    }
    const kv = line.match(/^( *)(- )?([a-z_]+):\s*(.*)$/);
    if (!kv) continue;
    const depth = kv[1].length + (kv[2] ? 2 : 0);
    const key = kv[3];
    const value = kv[4].trim().replace(/^"(.*)"$/, "$1");
    if (section === "consumers") {
      if (depth === 4 && ["username", "id", "custom_id"].includes(key)) note(`consumers.${key}`, value);
      if (key === "key") note("keyauth_credentials.key", value);
    } else if (section === "services" && key === "name") {
      note(depth === 4 ? "services.name" : "routes.name", value);
    } else if (section === "plugins") {
      if (depth === 4 && key === "name") {
        closePlugin();
        plugin = { name: value, route: null };
      } else if (depth === 4 && key === "route" && plugin) {
        plugin.route = value;
      }
    }
  }
  closePlugin();
  return [...counts].filter(([, n]) => n > 1).map(([k, n]) => `${k} x${n}`);
}

let upstream, gateway;

async function main() {
  // ---- 0. this run's names and ports (AER-033) ----------------------------
  const taken = new Set();
  const pick = async (envName, salt) => {
    if (process.env[envName]) return Number(process.env[envName]);
    const port = await freePort(derivedPort(salt), taken);
    taken.add(port);
    return port;
  };
  GATEWAY_PORT = await pick("GATEWAY_PORT", "gateway");
  ISSUER = `http://127.0.0.1:${GATEWAY_PORT}`;
  UPSTREAM_PORT = await pick("UPSTREAM_PORT", "upstream");
  KONG_PROXY_PORT = await pick("KONG_PROXY_PORT", "kong");
  console.log(
    `run ${RUN_ID}: database ${DB}, container ${CONTAINER}, ` +
      `ports gateway=${GATEWAY_PORT} upstream=${UPSTREAM_PORT} kong=${KONG_PROXY_PORT}`,
  );

  // ---- 1. the counting upstream -----------------------------------------
  beforeCreating("the counting upstream");
  upstream = spawn("node", [path.join(here, "upstream.mjs")], {
    env: { ...process.env, UPSTREAM_PORT: String(UPSTREAM_PORT) },
    stdio: "inherit",
  });
  await waitFor(async () => (await upstreamCount()) === 0, 15_000, "the counting upstream");

  // ---- 2. a fresh gateway ------------------------------------------------
  // CREATE, never drop-then-create. A database by this name already existing
  // means another run with this id, or a leftover — either way not ours to
  // destroy, so the run stops here and says so. The comment is the mark
  // teardown checks before it drops anything.
  beforeCreating(`database ${DB}`);
  try {
    execFileSync("psql", [`${PG}/postgres`, "-v", "ON_ERROR_STOP=1", "-c",
      `CREATE DATABASE ${DB}`], { stdio: "pipe" });
  } catch (e) {
    throw new Error(
      `could not create database ${DB} — if it already exists it belongs to another run and this one will not drop it: ` +
        String(e.stderr ?? e.message).trim().slice(0, 200),
    );
  }
  created.db = true;
  execFileSync("psql", [`${PG}/postgres`, "-v", "ON_ERROR_STOP=1", "-c",
    `COMMENT ON DATABASE ${DB} IS '${DB_MARK}'`], { stdio: "pipe" });

  // ADR-0189 R25: under the strict defaults every sign-off the demo seed makes (an
  // agent config edit, a model-card approval, an admission) takes a signed AI BOM
  // snapshot and is REFUSED 409 `bom_signing_unavailable` while no receipt signing
  // key is configured. A deployment holds that key (ADR-0116), so this run's
  // gateway does too: an ephemeral, TEST-ONLY Ed25519 key made here, outside the
  // source tree, and removed at teardown — unless the caller set one.
  const receiptKey = {};
  if (!process.env.REGULAIT_RECEIPT_SIGNING_KEY && !process.env.REGULAIT_RECEIPT_SIGNING_KEY_ID) {
    beforeCreating("the receipt signing key");
    const keyDir = mkdtempSync(path.join(tmpdir(), `kong-e2e-receipt-${RUN_ID}-`));
    created.receiptKeyDir = keyDir;
    const file = path.join(keyDir, "receipt.pem");
    writeFileSync(file, generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    receiptKey.REGULAIT_RECEIPT_SIGNING_KEY = file;
    receiptKey.REGULAIT_RECEIPT_SIGNING_KEY_ID = `kong-e2e-receipt-${RUN_ID}`;
  }
  // ADR-0188 S7: the PDP client takes a self token, which the gateway's ISSUER
  // signs and names. A deployment holds an issuer key (REGULAIT_IDENTITY_SIGNING_KEY,
  // the receipt-key pattern) and a public URL; this run's gateway does too: an
  // ephemeral, TEST-ONLY Ed25519 key beside the receipt key, and the loopback
  // address the harness reaches it at. The first signature records the single
  // configured key as the active one (a first load).
  const identityKey = {};
  if (!process.env.REGULAIT_IDENTITY_SIGNING_KEY) {
    beforeCreating("the identity signing key");
    const keyDir = created.receiptKeyDir ?? mkdtempSync(path.join(tmpdir(), `kong-e2e-receipt-${RUN_ID}-`));
    created.receiptKeyDir = keyDir;
    const file = path.join(keyDir, "identity.pem");
    writeFileSync(file, generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    identityKey.REGULAIT_IDENTITY_SIGNING_KEY = file;
  }
  // ADR-0234 batch 7b: the first boot creates the regulait_runtime_<database> login through the owner connection and serves
  // every request on it, so this suite runs with row-level security binding the gateway (never the privileged opt-in)
  const installSecrets = {};
  if (!process.env.REGULAIT_INSTALL_SECRETS_DIR && !process.env.REGULAIT_RUNTIME_DATABASE_URL) {
    const dir = mkdtempSync(path.join(tmpdir(), `kong-e2e-install-${RUN_ID}-`));
    created.installSecretsDir = dir;
    installSecrets.REGULAIT_INSTALL_SECRETS_DIR = dir;
  }
  const env = {
    ...process.env,
    ...receiptKey,
    ...identityKey,
    ...installSecrets,
    REGULAIT_PUBLIC_URL: ISSUER,
    REGULAIT_DEPLOY_MODE: DEPLOY_MODE,
    DATABASE_URL: `${PG}/${DB}`,
    REGULAIT_BOOTSTRAP_TOKEN: BOOT,
    // ADR-0167 amendment (S-02): the demo seed creates an active admin, which
    // retires the bootstrap token by default; this harness drives the gateway
    // with that token throughout, so it keeps it working (a test-only relaxation).
    REGULAIT_BOOTSTRAP_AFTER_ADMIN: "1",
    REGULAIT_DATA_KEY: DATA_KEY,
    PORT: String(GATEWAY_PORT),
  };
  beforeCreating("the seed");
  execFileSync("node", [path.join(repoRoot, "apps/gateway/dist/seed.js"), "--seed-demo"], {
    env, stdio: "pipe", maxBuffer: 16 * 1024 * 1024,
  });
  beforeCreating("the gateway");
  gateway = spawn("node", [path.join(repoRoot, "apps/gateway/dist/main.js")], { env, stdio: "inherit" });
  const base = `http://127.0.0.1:${GATEWAY_PORT}`;
  const boot = { authorization: `Bearer ${BOOT}` };
  await waitFor(async () => (await api("GET", `${base}/health`)).status === 200, 30_000, "the gateway");

  // ---- 3. two users: one entitled, one not -------------------------------
  const users = (await api("GET", `${base}/v1/users`, undefined, boot)).json.users;
  const servers = (await api("GET", `${base}/v1/servers`, undefined, boot)).json.servers ?? [];
  if (!servers.length) throw new Error("the seed registered no MCP server — nothing to govern");
  // ADR-0364: the first-party Robots server (seeded by migration, in-process) is not the demo upstream
  const server = servers.find((s) => s.transport !== "first_party") ?? servers[0];
  const tools = (await api("GET", `${base}/v1/servers/${server.id}/tools`, undefined, boot)).json.tools ?? [];
  if (!tools.length) throw new Error("the seeded server has no tools — nothing to govern");
  // Tool A is a READ tool, chosen by name. The inventory route returns rows in no set order, and the demo seed's fleet
  // approval rule makes every write `approval_required` for every user, so `tools[0]` made the entitled control (and the
  // anonymous fallback's non-vacuity probe) depend on the database's row order.
  const tool = tools.filter((t) => t.kind === "read").sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))[0];
  if (!tool) throw new Error("the seeded server has no read tool — the allow control needs one (writes pause under the seed's fleet approval rule)");
  // AER-028: a real seeded project, so the `project_id` the plugin sends is a
  // uuid the PDP can resolve rather than a literal that would be refused.
  const projects = (await api("GET", `${base}/v1/projects`, undefined, boot)).json.projects ?? [];
  if (!projects.length) throw new Error("the seed created no project — the context assertion needs one");
  const project = projects[0];

  const entitled = users.find((u) => u.email === "dana@regulait.local") ?? users[0];
  const stranger = users.find((u) => u.id !== entitled.id);
  if (!stranger) throw new Error("the seed has only one user — the spoof case needs two");

  // give the entitled user exactly this tool, and make sure the stranger has nothing
  await mintGrant(base, { userId: entitled.id, serverId: server.id, toolName: tool.name }, boot);

  // A PURPOSE-SCOPED PDP CREDENTIAL (AER-027), not an administrator key.
  //
  // This used to mint an admin API key, because `/v1/authz/check` was
  // admin-gated and nothing else could reach it — so the harness modelled, and
  // the docs recommended, putting a control-plane administrator token inside a
  // data-plane proxy. AER-027 narrowed that to a 'pdp' virtual key, and
  // ADR-0188 S7 retired THAT bearer value: the PDP client is now a `pdp`
  // WORKLOAD IDENTITY holding its own Ed25519 key. It takes a DPoP-bound self
  // token whose audience is the check route, so it cannot dispatch, cannot read
  // a ledger and cannot mint anything, and a copied token is useless without
  // the key.
  //
  // The harness uses it because a verification that exercises a MORE privileged
  // credential than the product recommends is verifying the wrong deployment.
  const admin = users.find((u) => u.email === "admin@regulait.local");
  created.base = base;
  created.boot = boot;
  beforeCreating("the PDP client identity");
  const ident = await withStepUpOff(() => api("POST", `${base}/v1/workload-identities`,
    { kind: "pdp", sponsorUserIds: [admin.id], environments: [DEPLOY_MODE] }, boot));
  if (ident.status !== 201) throw new Error(`could not create the PDP client identity: ${ident.status} ${JSON.stringify(ident.json).slice(0, 200)}`);
  // remembered so teardown can revoke it even when an assertion below throws
  created.pdpIdentityId = ident.json.id;
  // the key is made HERE and only its public half is sent: the gateway never holds the private key
  const pdpPrivate = generateKeyPairSync("ed25519").privateKey;
  const { kty, crv, x } = pdpPrivate.export({ format: "jwk" });
  const bound = await withStepUpOff(() => api("POST", `${base}/v1/workload-identities/${created.pdpIdentityId}/credentials`,
    { kind: "jwk", publicJwk: { kty, crv, x } }, boot));
  if (bound.status !== 201) throw new Error(`could not bind the PDP client key: ${bound.status} ${JSON.stringify(bound.json).slice(0, 200)}`);
  // one line (an env-file holds one): base64url of the PKCS#8 DER, which the plugin also accepts as PEM
  const pdpKey = pdpPrivate.export({ type: "pkcs8", format: "der" }).toString("base64url");
  {
    const control = await pdpClientControl(base, ISSUER, pdpPrivate, { kty, crv, x });
    check("control: the PDP client's key takes a self token and asks, from outside Kong (ADR-0188 S7)",
      control.ok, control.steps.join("; "));
    if (!control.ok) {
      console.error(`  PDP client control steps: ${control.steps.join("; ")}`);
      // the gateway's own audited reason codes for the refusals (codes only: never a key, token or proof)
      try {
        const codes = psqlScalar(
          "SELECT coalesce(string_agg(code, ', '), '(none)') FROM (SELECT coalesce(detail->>'code', '?') AS code FROM audit_log " +
            "WHERE rule_id IN ('workload-token-refused', 'workload-token-issued') ORDER BY at DESC LIMIT 6) r",
        );
        console.error(`  audited token outcomes (newest first): ${codes}`);
      } catch (e) {
        console.error(`  could not read the audited token outcomes: ${e instanceof Error ? e.message.split("\n")[0] : e}`);
      }
    }
  }

  // AER-034 — a THIRD subject, entitled to the tool AND caught by an approval
  // rule, so the `approval_required` branch can be asserted end to end. It needs
  // its own user because the entitled consumer's `allow` is the control for
  // every other case: putting a rule on THEM would turn assertion (b) into a
  // different test.
  beforeCreating("the approval-required subject");
  const pending = (
    await api("POST", `${base}/v1/users`, { email: `kong-pending-${Date.now()}@kong.example`, displayName: "Kong pending" }, boot)
  ).json;
  if (!pending?.id) throw new Error(`could not create the approval-required subject: ${JSON.stringify(pending).slice(0, 200)}`);
  await mintGrant(base, { userId: pending.id, serverId: server.id, toolName: tool.name }, boot);
  const rule = await api(
    "POST",
    `${base}/v1/rules/approvals`,
    {
      scope: "user",
      userId: pending.id,
      serverScope: "server",
      serverId: server.id,
      toolName: tool.name,
      approverUserId: admin.id,
    },
    boot,
  );
  if (rule.status !== 201) {
    throw new Error(`could not create the approval rule: ${rule.status} ${JSON.stringify(rule.json).slice(0, 200)}`);
  }

  // AER-026 — a DEACTIVATED subject whose grant survives. ADR-0022's
  // deactivate-is-not-delete keeps every grant, which is exactly why the PDP
  // has to refuse on the account's state rather than on its entitlements: an
  // offboarded user with a Kong consumer still mapped to them is the realistic
  // shape of this, and "sign-in is blocked" is not "the tools are blocked".
  beforeCreating("the deactivated subject");
  const disabled = (
    await api("POST", `${base}/v1/users`, { email: `kong-disabled-${Date.now()}@kong.example`, displayName: "Kong disabled" }, boot)
  ).json;
  if (!disabled?.id) throw new Error(`could not create the deactivated subject: ${JSON.stringify(disabled).slice(0, 200)}`);
  await mintGrant(base, { userId: disabled.id, serverId: server.id, toolName: tool.name }, boot);
  const deactivated = await api("POST", `${base}/v1/users/${disabled.id}/deactivate`, { reason: "kong harness" }, boot);
  if (deactivated.status !== 200) {
    throw new Error(`could not deactivate the subject: ${deactivated.status} ${JSON.stringify(deactivated.json).slice(0, 200)}`);
  }

  // AER-030 — A SECOND ROUTE BOUND TO A DISTINCT SERVER AND TOOL, with the
  // entitlements CROSSED: the entitled consumer is allowed on route A and
  // refused on route B, a second consumer the other way round. Every earlier
  // route in this file bound the same server/tool, so a plugin that ignored
  // its per-route config and asked one question for all of them would have
  // passed every assertion — the per-route binding is the whole reason the
  // plugin replaced the pre-function (handler.lua, reason 3), and it had never
  // been tested.
  //
  // Tool B is a READ tool on the OTHER seeded server that the PDP already
  // refuses the entitled user; found by asking the PDP rather than by assuming
  // the seed's order, because the seed's roles make several tools hers.
  const serverB = servers.find((s) => s.id !== server.id && s.transport !== "first_party");
  if (!serverB) throw new Error("the seed registered one server — the two-route case needs two");
  const toolsB = ((await api("GET", `${base}/v1/servers/${serverB.id}/tools`, undefined, boot)).json.tools ?? [])
    .filter((t) => t.kind === "read");
  let toolB = null;
  for (const t of toolsB) {
    const probe = await api("POST", `${base}/v1/authz/check`,
      { userId: entitled.id, serverId: serverB.id, toolName: t.name }, boot);
    if (probe.json.decision === "deny") {
      toolB = t;
      break;
    }
  }
  if (!toolB) throw new Error(`no read tool on ${serverB.name} refuses the entitled user — the crossed case needs one`);
  beforeCreating("the second route's subject");
  const other = (
    await api("POST", `${base}/v1/users`, { email: `kong-other-${Date.now()}@kong.example`, displayName: "Kong other" }, boot)
  ).json;
  if (!other?.id) throw new Error(`could not create the second route's subject: ${JSON.stringify(other).slice(0, 200)}`);
  await mintGrant(base, { userId: other.id, serverId: serverB.id, toolName: toolB.name }, boot);

  // AER-026 — THE USER THE ANONYMOUS FALLBACK IS MAPPED TO, entitled to tool A.
  //
  // Its own user, because Kong's declarative loader enforces
  // `consumers.custom_id` as UNIQUE: mapping the anonymous consumer to the
  // entitled user's id (as the first draft of this case did) is a config Kong
  // refuses to load, so not one assertion would ever have run. Entitled to the
  // route's tool, so the PDP WOULD answer `allow` for it — which leaves the
  // credential check as the only thing that can refuse the anonymous request.
  beforeCreating("the anonymous fallback's user");
  const fallback = (
    await api("POST", `${base}/v1/users`, { email: `kong-fallback-${Date.now()}@kong.example`, displayName: "Kong anonymous fallback" }, boot)
  ).json;
  if (!fallback?.id) throw new Error(`could not create the anonymous fallback's user: ${JSON.stringify(fallback).slice(0, 200)}`);
  await mintGrant(base, { userId: fallback.id, serverId: server.id, toolName: tool.name }, boot);
  {
    // NON-VACUITY, asked of the PDP directly: this user IS allowed the tool,
    // so a refusal on the anonymous route cannot be an entitlement refusal.
    const probe = await api("POST", `${base}/v1/authz/check`,
      { userId: fallback.id, serverId: server.id, toolName: tool.name }, boot);
    if (probe.json.decision !== "allow") {
      throw new Error(`the anonymous fallback's user is not allowed tool A (${JSON.stringify(probe.json).slice(0, 200)}) — the case would be vacuous`);
    }
  }

  // Kong's OWN ids for its consumers, declared rather than left to Kong's
  // deterministic generation, so assertion (n) can check the exact identity
  // the ledger recorded rather than only a username.
  const kongIds = {
    entitled: randomUUID(),
    stranger: randomUUID(),
    pending: randomUUID(),
    other: randomUUID(),
    unmapped: randomUUID(),
    ambiguous: randomUUID(),
    deleted: randomUUID(),
    disabled: randomUUID(),
    anonymous: randomUUID(),
  };

  // ---- 4. Kong, DB-less, with the plugin mounted -------------------------
  // The declarative config is GENERATED because `custom_id` must carry a real
  // RegulAIt user UUID that only exists after seeding. A checked-in kong.yml
  // could never express that, which is itself part of why the first adapter
  // reached for an environment variable.
  beforeCreating("the declarative directory");
  const dir = mkdtempSync(path.join(tmpdir(), `kong-e2e-${RUN_ID}-`));
  created.scratchDir = dir;
  // `mkdtemp` creates the directory 0700 and owned by THIS user; Kong runs as
  // the `kong` user inside the container and cannot traverse it. That is the
  // whole of the first real container failure — "Permission denied" parsing the
  // declarative config, nothing to do with its contents or the plugin.
  chmodSync(dir, 0o755);
  const declarative = `_format_version: "3.0"
services:
  - name: governed
    url: http://host.docker.internal:${UPSTREAM_PORT}
    routes:
      - name: governed-route
        paths: ["/governed"]
        strip_path: true
      # AER-034 — two more governed routes, differing ONLY in where their plugin
      # instance points its PDP. A plugin's config is per route, which is what
      # makes "the same upstream, a broken decision point" expressible at all.
      - name: pdp-500-route
        paths: ["/pdp-500"]
        strip_path: true
      - name: pdp-junk-route
        paths: ["/pdp-junk"]
        strip_path: true
      # AER-036 — a route whose DECLARED session origin contradicts the
      # credential its auth plugin actually presents. key-auth means the origin
      # is observably 'api_key'; the config below declares 'oidc'. That is the
      # exact shape this harness used to SHIP (key-auth plus session_origin:
      # "sso"), so it is now a route whose only job is to be refused.
      - name: origin-lie-route
        paths: ["/origin-lie"]
        strip_path: true
      # AER-026 — a route whose key-auth falls back to an ANONYMOUS consumer
      # when authentication fails, and that consumer is mapped to a real user
      # entitled to this route's tool. This is the shape in which "a subject
      # header with no credential"
      # still reaches the plugin with a consumer set: the plugin must notice
      # that nobody presented anything and refuse, never decide as that user.
      - name: anonymous-route
        paths: ["/anonymous"]
        strip_path: true
      # AER-030 — the second governed route, bound to a DIFFERENT server and
      # tool than governed-route. Same upstream, same PDP, same auth plugin:
      # the only thing that differs is the plugin instance's config, which is
      # what makes "each route asks about what IT fronts" testable at all.
      - name: second-route
        paths: ["/second"]
        strip_path: true
consumers:
  - username: entitled
    id: "${kongIds.entitled}"
    custom_id: "${entitled.id}"
    keyauth_credentials:
      - key: entitled-key
  # AER-030 — entitled to tool B on server B and to nothing on server A
  - username: other
    id: "${kongIds.other}"
    custom_id: "${other.id}"
    keyauth_credentials:
      - key: other-key
  - username: stranger
    id: "${kongIds.stranger}"
    custom_id: "${stranger.id}"
    keyauth_credentials:
      - key: stranger-key
  - username: pending
    id: "${kongIds.pending}"
    custom_id: "${pending.id}"
    keyauth_credentials:
      - key: pending-key
  # AER-026 — the identities the plugin must refuse BEFORE asking anyone.
  # No custom_id at all: nothing to decide about.
  - username: unmapped
    id: "${kongIds.unmapped}"
    keyauth_credentials:
      - key: unmapped-key
  # A custom_id that is a human identity rather than the user's primary key.
  # It is not a mapping to ONE user, and the PDP would refuse the question as
  # malformed — which the plugin must report as a mapping error, not an outage.
  - username: ambiguous
    id: "${kongIds.ambiguous}"
    custom_id: "${entitled.email}"
    keyauth_credentials:
      - key: ambiguous-key
  # A well-formed user id that names nobody — the shape of a deleted identity
  # in a product with no hard delete (ADR-0022): a consumer left pointing at an
  # account that is gone, or that never existed here.
  - username: deleted
    id: "${kongIds.deleted}"
    custom_id: "${randomUUID()}"
    keyauth_credentials:
      - key: deleted-key
  # A deactivated user, grant intact.
  - username: disabled
    id: "${kongIds.disabled}"
    custom_id: "${disabled.id}"
    keyauth_credentials:
      - key: disabled-key
  # The anonymous fallback for anonymous-route: no credentials, and mapped to
  # a real user entitled to tool A — the worst configuration an operator could
  # ship. Its OWN user: custom_id is unique across consumers, and Kong refuses
  # to load a config that maps two consumers to one id.
  - username: anonymous
    id: "${kongIds.anonymous}"
    custom_id: "${fallback.id}"
plugins:
  - name: key-auth
    route: governed-route
    config:
      key_names: ["apikey"]
  - name: regulait-authz
    route: governed-route
    config:
      pdp_url: "http://host.docker.internal:${GATEWAY_PORT}"
      # A VAULT REFERENCE, NOT THE SECRET. The declarative file has to be
      # readable by the \`kong\` user inside the container, and the first version
      # achieved that by chmod 0644 — with a plaintext UNRESTRICTED ADMIN TOKEN
      # inside it. On a CI runner that is ephemeral; on a developer's machine it
      # is a durable control-plane credential sitting world-readable in /tmp.
      # The key now arrives as an environment variable the container resolves at
      # read time, which is also exactly the pattern this repo tells operators
      # to use (\`referenceable = true\` on the field is what permits it), so the
      # harness exercises the recommended secret handling instead of a shortcut
      # no customer should copy.
      pdp_client_key: "{vault://env/regulait-pdp-client-key}"
      issuer: "${ISSUER}"
      server_id: "${server.id}"
      tool_name: "${tool.name}"
      # AER-028's context, on the route that fronts the tool. Sent so assertion
      # (f) below can prove the adapter really carries it rather than the README
      # claiming it does.
      project_id: "${project.id}"
      # AER-036 — NO declared origin here, on purpose. This route runs key-auth,
      # so the origin is DERIVED from the credential Kong actually authenticated
      # with ('api_key'), and assertion (i) checks the exact value that reached
      # the ledger. The previous version of this file declared 'sso' on this very
      # route, which is what made the finding demonstrable from the shipped
      # example rather than only in theory.
      timeout_ms: 2000
  # The two broken-PDP routes. key-auth on each, because the plugin refuses an
  # unauthenticated request before it ever calls a PDP — without auth these would
  # assert the wrong branch.
  - name: key-auth
    route: pdp-500-route
    config:
      key_names: ["apikey"]
  - name: regulait-authz
    route: pdp-500-route
    config:
      # the plugin appends /v1/authz/check, so this resolves to the upstream's
      # non-counting stub path that answers 500
      pdp_url: "http://host.docker.internal:${UPSTREAM_PORT}/__pdp500"
      pdp_client_key: "{vault://env/regulait-pdp-client-key}"
      issuer: "${ISSUER}"
      server_id: "${server.id}"
      tool_name: "${tool.name}"
      timeout_ms: 2000
  - name: key-auth
    route: pdp-junk-route
    config:
      key_names: ["apikey"]
  - name: regulait-authz
    route: pdp-junk-route
    config:
      # 200 with a body cjson cannot decode — an unreadable answer must refuse,
      # never be treated as an allow
      pdp_url: "http://host.docker.internal:${UPSTREAM_PORT}/__pdpjunk"
      pdp_client_key: "{vault://env/regulait-pdp-client-key}"
      issuer: "${ISSUER}"
      server_id: "${server.id}"
      tool_name: "${tool.name}"
      timeout_ms: 2000
  - name: key-auth
    route: origin-lie-route
    config:
      key_names: ["apikey"]
  - name: regulait-authz
    route: origin-lie-route
    config:
      # A WORKING PDP. The refusal under test must come from the contradiction
      # and not from a broken decision point, so this points at the real gateway
      # exactly as the governed route does.
      pdp_url: "http://host.docker.internal:${GATEWAY_PORT}"
      pdp_client_key: "{vault://env/regulait-pdp-client-key}"
      issuer: "${ISSUER}"
      server_id: "${server.id}"
      tool_name: "${tool.name}"
      # key-auth is on this route, so the credential says 'api_key'. Declaring
      # 'oidc' is the lie, and the plugin must refuse rather than send either
      # value: the declared one is false, and silently substituting the derived
      # one would override a policy intent nobody revisited.
      asserted_session_origin: "oidc"
      timeout_ms: 2000
  - name: key-auth
    route: anonymous-route
    config:
      key_names: ["apikey"]
      anonymous: "${kongIds.anonymous}"
  - name: regulait-authz
    route: anonymous-route
    config:
      # A WORKING PDP, so the refusal under test can only be the plugin's own.
      pdp_url: "http://host.docker.internal:${GATEWAY_PORT}"
      pdp_client_key: "{vault://env/regulait-pdp-client-key}"
      issuer: "${ISSUER}"
      server_id: "${server.id}"
      tool_name: "${tool.name}"
      timeout_ms: 2000
  - name: key-auth
    route: second-route
    config:
      key_names: ["apikey"]
  - name: regulait-authz
    route: second-route
    config:
      pdp_url: "http://host.docker.internal:${GATEWAY_PORT}"
      pdp_client_key: "{vault://env/regulait-pdp-client-key}"
      issuer: "${ISSUER}"
      # THE DISTINCT BINDING (AER-030)
      server_id: "${serverB.id}"
      tool_name: "${toolB.name}"
      project_id: "${project.id}"
      timeout_ms: 2000
`;
  writeFileSync(path.join(dir, "kong.yml"), declarative);
  chmodSync(path.join(dir, "kong.yml"), 0o644);

  // THE KEY'S HOST LOCATION (AER-033): a 0600 file in its own 0700 directory
  // — never the declarative directory, which has to be 0755 for the `kong`
  // user inside the container to traverse. The container receives it through
  // `--env-file`, read by the docker CLI running as THIS user, so the key is
  // on no command line and in no file anyone else can open. It remains
  // visible to `docker inspect` for whoever can already talk to the daemon,
  // which is root-equivalent on any host; that is the honest floor.
  beforeCreating("the key directory");
  const secretDir = mkdtempSync(path.join(tmpdir(), `kong-e2e-secret-${RUN_ID}-`));
  created.secretDir = secretDir;
  const keyFile = path.join(secretDir, "pdp.env");
  writeFileSync(keyFile, `REGULAIT_PDP_CLIENT_KEY=${pdpKey}\n`, { mode: 0o600 });

  // THE IMAGE, AS THE DAEMON HOLDS IT (AER-034). The job pins Kong by digest;
  // this prints, in the harness's own output, the digest the container was
  // really started from — and when the reference carries one, the image
  // store must agree, or the run stops rather than proceed on an image it
  // cannot name.
  const inspectDigests = () =>
    sh("docker", ["image", "inspect", "--format", '{{join .RepoDigests ","}}', KONG_IMAGE]).trim();
  let repoDigests;
  try {
    repoDigests = inspectDigests();
  } catch {
    sh("docker", ["pull", KONG_IMAGE], { stdio: "pipe" });
    repoDigests = inspectDigests();
  }
  console.log(`kong image: ${KONG_IMAGE}\n  repo digests: ${repoDigests || "(none — a locally built image)"}`);
  const pinned = KONG_IMAGE.match(/@(sha256:[0-9a-f]{64})$/)?.[1] ?? null;
  if (pinned && !repoDigests.includes(pinned)) {
    throw new Error(`the image store's digests (${repoDigests}) do not include the pinned ${pinned}`);
  }

  // THE CONFIG KONG WILL BE HANDED, CHECKED FOR THE COLLISIONS KONG REFUSES.
  // Kong's declarative loader enforces uniqueness on several fields; a
  // collision is a config it will not load, and the only symptom is a
  // container that never comes up. The first draft of the anonymous-fallback
  // case mapped two consumers to one custom_id and would have failed exactly
  // that way. Checking here names the collision before a container exists.
  {
    const collisions = declarativeCollisions(declarative);
    if (collisions.length) {
      throw new Error(`the generated declarative config repeats values Kong requires to be unique: ${collisions.join("; ")}`);
    }
  }

  // NO `docker rm -f` FIRST. A container by this name already existing is
  // another run's (or a leftover that is not ours to decide about), and
  // `docker run` refusing the name is the right outcome: this run stops and
  // says so. The id the daemon returns, not the name, is what teardown uses,
  // and the label is what it checks before removing anything.
  beforeCreating(`container ${CONTAINER}`);
  const containerId = sh("docker", [
    "run", "-d", "--name", CONTAINER,
    "--label", `${RUN_LABEL}=${RUN_ID}`,
    "--add-host", "host.docker.internal:host-gateway",
    "-v", `${dir}:/kong/declarative`,
    "-v", `${path.join(repoRoot, "integrations/kong/kong")}:/opt/regulait/kong`,
    // The secret, out of band of the config file; see the key file above.
    "--env-file", keyFile,
    "-e", "KONG_DATABASE=off",
    // WITHOUT THESE, A FATAL STARTUP ERROR IS INVISIBLE. Kong writes its error
    // log to a file inside the container by default, so `docker logs` came back
    // EMPTY on the first run and the only signal was a 60s timeout — a harness
    // that cannot say why it failed is barely better than no harness.
    "-e", "KONG_PROXY_ERROR_LOG=/dev/stderr",
    "-e", "KONG_ADMIN_ERROR_LOG=/dev/stderr",
    "-e", "KONG_PROXY_ACCESS_LOG=/dev/stdout",
    "-e", "KONG_LOG_LEVEL=info",
    "-e", "KONG_DECLARATIVE_CONFIG=/kong/declarative/kong.yml",
    "-e", "KONG_PLUGINS=bundled,regulait-authz",
    "-e", "KONG_LUA_PACKAGE_PATH=/opt/regulait/?.lua;;",
    "-e", `KONG_PROXY_LISTEN=0.0.0.0:${KONG_PROXY_PORT}`,
    "-p", `${KONG_PROXY_PORT}:${KONG_PROXY_PORT}`,
    KONG_IMAGE,
  ]).trim();
  if (!/^[0-9a-f]{12,64}$/.test(containerId)) throw new Error(`docker run returned no container id: '${containerId.slice(0, 80)}'`);
  created.container = containerId;

  const proxy = `http://127.0.0.1:${KONG_PROXY_PORT}/governed/anything`;

  // A CONTAINER THAT DIED IS NOT A CONTAINER THAT IS SLOW. Distinguishing the
  // two is the difference between a 3-second answer and a 60-second timeout
  // that says nothing: poll the container's STATE, and fail the moment it has
  // exited rather than waiting out the clock on something already dead.
  const state = () => {
    try {
      return sh("docker", ["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", containerId]).trim();
    } catch {
      return "gone 1";
    }
  };
  const dumpKong = (why) => {
    console.error(`--- kong container ${CONTAINER} (${why}): ${state()} ---`);
    console.error(shBoth(`docker logs ${containerId}`).slice(-8000) || "(container produced no output at all)");
    // Kong validates the declarative config at boot; if that is what rejected
    // it, this prints the actual complaint instead of leaving it to inference.
    console.error("--- kong config parse ---");
    console.error(
      shBoth(`docker run --rm -v ${dir}:/kong/declarative ${KONG_IMAGE} kong config parse /kong/declarative/kong.yml`),
    );
    console.error("--- the generated declarative config ---");
    // The file no longer contains the secret (it holds a vault reference), but
    // the redaction stays: a dump that depends on the file never regaining one
    // is a dump that leaks the day it does.
    console.error(shBoth(`cat ${path.join(dir, "kong.yml")}`).replace(/pdp_client_key: "[^"]*"/, 'pdp_client_key: "<redacted>"'));
  };

  // Its own loop rather than waitFor(): waitFor swallows exceptions and retries,
  // which is right for "not up yet" and exactly wrong for "already dead" — the
  // early exit has to be a return, not a throw, or it is silently retried until
  // the timeout it was added to avoid.
  {
    const deadline = Date.now() + 90_000;
    let reason = "timeout";
    let up = false;
    for (;;) {
      const st = state();
      if (!st.startsWith("running")) {
        reason = `container is '${st}'`;
        break;
      }
      if ((await fetch(proxy).catch(() => null)) !== null) {
        up = true;
        break;
      }
      if (Date.now() > deadline) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    if (!up) {
      dumpKong(reason);
      throw new Error(`Kong did not come up: ${reason}`);
    }
  }

  console.log("\nassertions:");

  // (z) THE KEY'S HOST LOCATION IS NOT READABLE BY ANYONE ELSE (AER-033) —
  //     tried as a user that is not the runner, not inferred from mode bits.
  //     The control shows the runner itself CAN read it, so "unreadable" is
  //     the permission and not a missing file; and the one file that must be
  //     world-readable (the declarative config, for the kong user) is checked
  //     to hold the vault reference and not the key.
  {
    const canary = readAsNonRunner(keyFile);
    check("canary: a non-runner user cannot read the PDP key's host location",
      canary.readable === false && !String(canary.output).includes(pdpKey),
      canary.mechanism
        ? `via ${canary.mechanism}: readable=${canary.readable} ${String(canary.output).trim().slice(0, 120)}`
        : "no non-runner identity available: needs passwordless sudo (CI runners have it) or root with setpriv");
    check("control: the runner itself can read the key file",
      readFileSync(keyFile, "utf8").includes(pdpKey));
    const onDisk = readFileSync(path.join(dir, "kong.yml"), "utf8");
    check("the world-readable declarative config holds the vault reference and never the key",
      !onDisk.includes(pdpKey) && onDisk.includes("{vault://env/regulait-pdp-client-key}"));
  }

  // (y) ADR-0188 S7 — THE BEARER PDP KEY IS GONE. The plugin asked every case
  //     below with its own key's DPoP-bound self token; the credential it
  //     replaced is issued to no one, an administrator included.
  {
    const retired = await api("POST", `${base}/v1/virtual-keys`, { name: "kong-e2e-retired-pdp", userId: admin.id, purpose: "pdp" }, boot);
    check("ADR-0188 S7: a pdp bearer key is issued to no one (410 pdp_key_retired)",
      retired.status === 410 && retired.json.error === "pdp_key_retired", `status ${retired.status}`);
  }

  // (a) NO CREDENTIAL -> key-auth refuses, and nothing is proxied.
  await upstreamReset();
  let r = await fetch(proxy);
  check("an unauthenticated request never reaches the upstream",
    r.status === 401 && (await upstreamCount()) === 0, `status ${r.status}`);
  // AER-026 — and a subject header changes nothing about that: with no
  // credential there is no consumer, so the plugin never sees this request
  // and key-auth's refusal stands.
  r = await fetch(proxy, { headers: { "x-regulait-subject": entitled.id } });
  check("a subject header on a request with NO credential is still refused by key-auth",
    r.status === 401 && (await upstreamCount()) === 0, `status ${r.status}`);

  // (b) ALLOW -> the upstream IS reached. The control for every case below.
  //
  //     It carries the two client headers docs/product/IDE_INTEGRATION.md
  //     tells clients to send. They are NOT protocol headers: the plugin must
  //     let them through untouched, because refusing them refuses every
  //     request that carries project attribution — which is what the first
  //     draft of the refusal did by matching the whole `x-regulait-` prefix.
  const clientHeaders = { "x-regulait-project-id": project.id, "x-regulait-agent-id": `kong-e2e-agent-${RUN_ID}` };
  await upstreamReset();
  r = await fetch(proxy, { headers: { apikey: "entitled-key", ...clientHeaders } });
  check("an entitled consumer, sending the documented x-regulait-* client headers, reaches the upstream",
    r.status === 200 && (await upstreamCount()) === 1,
    `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, count ${await upstreamCount()}`);
  // and what reached it is checked where only the upstream can check it: the
  // client headers arrived unchanged, and none of the five protocol names did
  {
    const last = await upstreamLast();
    const got = last?.headers ?? {};
    const passed = Object.entries(clientHeaders).every(([h, v]) => got[h] === v);
    check("the documented client headers reach the upstream unchanged",
      last !== null && passed, `upstream saw ${JSON.stringify(Object.keys(got).filter((h) => h.startsWith("x-regulait-")))}`);
    const leaked = Object.keys(got).filter((h) => PROTOCOL_HEADERS.includes(h.replace(/_/g, "-")));
    check("the proxied request carries none of the five protocol headers",
      last !== null && leaked.length === 0, `leaked=${JSON.stringify(leaked)}`);
  }

  // (b2) A PROTOCOL HEADER PAST THE END OF THE SCAN. The plugin reads at most
  //      1000 request headers (Kong's ceiling for `get_headers`). A forged
  //      subject placed after the 1000th was never looked at by the first
  //      draft, which then relied on clearing five known names on the way out.
  //      The request must now be refused outright, named, and never proxied —
  //      and should it ever be proxied, the upstream is asked whether the
  //      claim arrived. `apikey` goes FIRST: key-auth reads only the first 100
  //      headers, and this case is about the plugin, not about key-auth.
  //      Short names keep the whole header block (~11 KB) well inside nginx's
  //      default client header buffers (4 x 8k), so a refusal here is the
  //      plugin's and not nginx's.
  {
    await upstreamReset();
    const padding = Array.from({ length: 1000 }, (_, i) => `x-p${i}: 1`);
    const raw = await rawRequest(KONG_PROXY_PORT, "/governed/anything", [
      "apikey: entitled-key",
      ...padding,
      `x-regulait-subject: ${entitled.id}`,
    ]);
    const proxied = await upstreamCount();
    const last = await upstreamLast();
    check("a protocol header after the 1000th header is never proxied",
      raw.status >= 400 && proxied === 0 && !(last?.headers ?? {})["x-regulait-subject"],
      `status ${raw.status}, upstream count ${proxied}, upstream saw subject=${JSON.stringify((last?.headers ?? {})["x-regulait-subject"] ?? null)}`);
    check("and the plugin refuses it itself, as too_many_headers",
      raw.status === 403 && raw.headers["x-regulait-reason"] === "too_many_headers",
      `status ${raw.status}, reason ${raw.headers["x-regulait-reason"]}`);
  }

  // (c) DENY -> 403 AND zero upstream calls. This is the assertion the Envoy
  //     adapter would have failed while looking correct from the client side.
  await upstreamReset();
  r = await fetch(proxy, { headers: { apikey: "stranger-key" } });
  check("a denied consumer is refused AND the upstream is never called",
    r.status === 403 && (await upstreamCount()) === 0,
    `status ${r.status}, upstream count ${await upstreamCount()}`);
  // AER-028 / ADR-0179 — the PDP decided that deny WITHOUT arguments (this
  // adapter never sends them), so the refusal says exactly that and no more:
  // `decidedWithout: ["args"]`. It does not claim the arguments were needed —
  // this stranger is refused for having no grant — because the PDP's answer
  // does not say so (ADR-0179 review, finding 5). PENDING ITS FIRST CI RUN
  // (plugin 0.4.0); the same behaviour is pinned by test/handler_spec.lua.
  {
    const denyBody = await r.json().catch(() => null);
    check("a deny decided without arguments is tagged decidedWithout: [\"args\"]",
      Array.isArray(denyBody?.decidedWithout) && denyBody.decidedWithout.includes("args") &&
        denyBody.notEvaluated === undefined,
      `body=${JSON.stringify(denyBody)}`);
  }

  // (d) FORGED SUBJECT -> a header naming the entitled user is REFUSED, with
  //     its own reason, whoever sends it. The stranger must not borrow an
  //     entitlement; the entitled consumer must not get through either,
  //     because "ignored" cannot be told from "honoured" in an access log and
  //     a forgery attempt is something an operator should see.
  await upstreamReset();
  for (const h of ["x-regulait-subject", "X-Regulait-Subject", "X-REGULAIT-SUBJECT"]) {
    r = await fetch(proxy, { headers: { apikey: "stranger-key", [h]: entitled.id } });
    check(`a forged ${h} does not borrow another user's entitlement`,
      r.status === 403 && r.headers.get("x-regulait-reason") === "forged_protocol_header" &&
        (await upstreamCount()) === 0,
      `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, upstream count ${await upstreamCount()}`);
  }
  r = await fetch(proxy, { headers: { apikey: "entitled-key", "x-regulait-subject": entitled.id } });
  check("a forged subject header is refused even from the consumer it names",
    r.status === 403 && r.headers.get("x-regulait-reason") === "forged_protocol_header" &&
      (await upstreamCount()) === 0,
    `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, upstream count ${await upstreamCount()}`);

  // (d2) DUPLICATE SUBJECT HEADERS (AER-026) — the same header twice, in two
  //      spellings, on two lines, which `fetch` cannot send. Whichever line a
  //      naive reader took, the request must be refused outright.
  await upstreamReset();
  for (const key of ["stranger-key", "entitled-key"]) {
    const raw = await rawRequest(KONG_PROXY_PORT, "/governed/anything", [
      `apikey: ${key}`,
      `x-regulait-subject: ${entitled.id}`,
      `X-Regulait-Subject: ${stranger.id}`,
    ]);
    check(`duplicate subject headers from ${key} are refused and never proxied`,
      raw.status === 403 && raw.headers["x-regulait-reason"] === "forged_protocol_header" &&
        (await upstreamCount()) === 0,
      `status ${raw.status}, reason ${raw.headers["x-regulait-reason"]}, upstream count ${await upstreamCount()}`);
  }

  // (k) THE IDENTITIES REFUSED BEFORE ANYONE IS ASKED (AER-026). Each is a
  //     consumer key-auth accepts, so the plugin — not the auth plugin — is
  //     what refuses, and each names its refusal so an operator is sent to the
  //     consumer mapping rather than to a policy.
  for (const [key, reason, what] of [
    ["unmapped-key", "consumer_not_mapped", "a consumer with no custom_id"],
    ["ambiguous-key", "consumer_not_mapped", "a consumer whose custom_id is an email, not a user id"],
  ]) {
    await upstreamReset();
    r = await fetch(proxy, { headers: { apikey: key } });
    check(`${what} is refused as '${reason}' and never proxied`,
      r.status === 403 && r.headers.get("x-regulait-reason") === reason && (await upstreamCount()) === 0,
      `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, upstream count ${await upstreamCount()}`);
  }
  // the two the PDP has to answer: a well-formed id nobody has, and a
  // deactivated account whose grant is still in place
  for (const [key, reason, what] of [
    ["deleted-key", "unknown_subject", "a consumer mapped to a user id nobody has"],
    ["disabled-key", "subject_disabled", "a consumer mapped to a DEACTIVATED user with a live grant"],
  ]) {
    await upstreamReset();
    r = await fetch(proxy, { headers: { apikey: key } });
    check(`${what} is refused as '${reason}' and never proxied`,
      r.status === 403 && r.headers.get("x-regulait-decision") === "deny" &&
        r.headers.get("x-regulait-reason") === reason && (await upstreamCount()) === 0,
      `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, upstream count ${await upstreamCount()}`);
  }
  // NON-VACUITY for the deactivated case: reactivate the account and the
  // same consumer, key and grant are allowed — so the refusal above was the
  // deactivation and not a missing entitlement.
  {
    const re = await api("POST", `${base}/v1/users/${disabled.id}/reactivate`, {}, boot);
    await upstreamReset();
    r = await fetch(proxy, { headers: { apikey: "disabled-key" } });
    check("control: the same consumer is allowed once the account is reactivated",
      re.status === 200 && r.status === 200 && (await upstreamCount()) === 1,
      `reactivate ${re.status}, status ${r.status}, count ${await upstreamCount()}`);
  }

  // (m) A SUBJECT HEADER WITH NO CREDENTIAL, on the route whose key-auth falls
  //     back to an anonymous consumer mapped to a real user the PDP ALLOWS on
  //     this tool (checked when that user was created). Kong sets a consumer
  //     here with no credential behind it; the plugin must refuse as
  //     unauthenticated rather than decide as the user that consumer names —
  //     and since that user's decision would be `allow`, the credential check
  //     is the only thing that can produce the refusal.
  {
    const anon = `http://127.0.0.1:${KONG_PROXY_PORT}/anonymous/anything`;
    await upstreamReset();
    r = await fetch(anon);
    check("no credential + an anonymous consumer mapped to an entitled user is refused as unauthenticated",
      r.status === 403 && r.headers.get("x-regulait-reason") === "unauthenticated" && (await upstreamCount()) === 0,
      `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, upstream count ${await upstreamCount()}`);
    r = await fetch(anon, { headers: { "x-regulait-subject": entitled.id } });
    check("and a subject header on that request is refused too, before anything else",
      r.status === 403 && (await upstreamCount()) === 0,
      `status ${r.status}, upstream count ${await upstreamCount()}`);
    // the route itself works for a real credential, so the two refusals above
    // are the plugin's and not a broken route
    await upstreamReset();
    r = await fetch(anon, { headers: { apikey: "entitled-key" } });
    check("control: the anonymous-fallback route proxies a REAL credential",
      r.status === 200 && (await upstreamCount()) === 1,
      `status ${r.status}, count ${await upstreamCount()}`);
  }

  // (o) TWO ROUTES, TWO BINDINGS, CROSSED ENTITLEMENTS (AER-030). Route A
  //     fronts tool A, route B fronts tool B on another server; `entitled` may
  //     use A only, `other` may use B only. Four requests, two allowed and two
  //     refused, and the refusals can only come from each route asking about
  //     ITS OWN binding — a plugin asking one question for every route would
  //     answer the same way on both.
  const second = `http://127.0.0.1:${KONG_PROXY_PORT}/second/anything`;
  await upstreamReset();
  r = await fetch(second, { headers: { apikey: "other-key" } });
  check("route B: the consumer entitled to tool B reaches the upstream",
    r.status === 200 && (await upstreamCount()) === 1, `status ${r.status}, count ${await upstreamCount()}`);
  await upstreamReset();
  r = await fetch(proxy, { headers: { apikey: "other-key" } });
  check("route A: the same consumer is refused — route A asks about tool A, which it lacks",
    r.status === 403 && (await upstreamCount()) === 0, `status ${r.status}, count ${await upstreamCount()}`);
  await upstreamReset();
  r = await fetch(second, { headers: { apikey: "entitled-key" } });
  check("route B: the consumer entitled to tool A is refused — route B asks about tool B",
    r.status === 403 && r.headers.get("x-regulait-decision") === "deny" && (await upstreamCount()) === 0,
    `status ${r.status}, decision ${r.headers.get("x-regulait-decision")}, count ${await upstreamCount()}`);
  // (the fourth leg, entitled on route A, is assertion (b) above)

  // (p) FORGED SERVER / TOOL / DECISION HEADERS (AER-030) — each sent by the
  //     consumer the claim would have helped, each refused with its own reason
  //     before any question is asked, and nothing proxied. The binding comes
  //     from the route's config and the decision from the PDP; a request
  //     cannot name either.
  for (const [key, url, forged, what] of [
    ["other-key", proxy, { "x-regulait-server-id": serverB.id, "x-regulait-tool": toolB.name },
      "a consumer refused on route A claims route A fronts the tool it IS entitled to"],
    ["entitled-key", second, { "x-regulait-server-id": server.id, "x-regulait-tool": tool.name },
      "a consumer refused on route B claims route B fronts tool A"],
    ["stranger-key", proxy, { "x-regulait-decision": "allow" },
      "a denied consumer asserts the decision"],
    ["stranger-key", proxy, { "x-regulait-decision": "allow", "x-regulait-reason": "forged" },
      "a denied consumer asserts the decision and its reason"],
    ["entitled-key", proxy, { "x-regulait-decision": "allow" },
      "an entitled consumer asserting the decision is refused all the same"],
  ]) {
    await upstreamReset();
    r = await fetch(url, { headers: { apikey: key, ...forged } });
    check(`${what}: refused as forged_protocol_header, never proxied`,
      r.status === 403 && r.headers.get("x-regulait-reason") === "forged_protocol_header" &&
        (await upstreamCount()) === 0,
      `status ${r.status}, reason ${r.headers.get("x-regulait-reason")}, count ${await upstreamCount()}`);
  }

  // (f) APPROVAL_REQUIRED — a DENY that is not a policy refusal (AER-034).
  //     The README claimed this was asserted and it was not. It is the one
  //     outcome a proxy filter cannot express (two outcomes, no third), so it
  //     maps to a 403 — and it must ALSO carry the header that keeps it
  //     distinguishable from "never", because that distinction is the entire
  //     reason the approvals queue exists. Zero upstream calls, like every
  //     other refusal.
  await upstreamReset();
  r = await fetch(proxy, { headers: { apikey: "pending-key" } });
  check("an approval_required is refused, named in a header, and never proxied",
    r.status === 403 &&
      r.headers.get("x-regulait-decision") === "approval_required" &&
      (await upstreamCount()) === 0,
    `status ${r.status}, decision ${r.headers.get("x-regulait-decision")}, count ${await upstreamCount()}`);

  // (g) A PDP THAT ANSWERS NON-200 (AER-034). A different branch from the
  //     unreachable case below — `res.status ~= 200` rather than `not res` —
  //     and the README claimed both. An answer the adapter will not act on must
  //     fail CLOSED.
  await upstreamReset();
  r = await fetch(`http://127.0.0.1:${KONG_PROXY_PORT}/pdp-500`, { headers: { apikey: "entitled-key" } });
  check("a PDP that answers non-200 fails CLOSED and proxies nothing",
    r.status >= 400 && (await upstreamCount()) === 0,
    `status ${r.status}, count ${await upstreamCount()}`);

  // (h) A PDP THAT ANSWERS UNPARSEABLY. The nastiest of the three: a 200 with a
  //     body the plugin cannot read is the shape most likely to be mistaken for
  //     success by a `if status == 200 then proceed` adapter.
  await upstreamReset();
  r = await fetch(`http://127.0.0.1:${KONG_PROXY_PORT}/pdp-junk`, { headers: { apikey: "entitled-key" } });
  check("a PDP whose answer cannot be parsed fails CLOSED and proxies nothing",
    r.status >= 400 && (await upstreamCount()) === 0,
    `status ${r.status}, count ${await upstreamCount()}`);

  // (i) THE QUESTION THE ADAPTER ASKS (AER-028). The README claimed the callout
  //     carried context and the plugin sent three fields. The PDP records what
  //     each decision was actually computed on, so the ledger is the place to
  //     check it — asserting on the plugin's source would only restate the code.
  {
    const rows = (await api("GET", `${base}/v1/audit?limit=200`, undefined, boot)).json.entries ?? [];
    const callouts = rows.filter((r) => (r.detail ?? {}).contextApplied !== undefined);
    const detail = callouts.length ? (callouts[0].detail ?? {}) : null;
    const applied = detail ? (detail.contextApplied ?? []) : null;
    check("the adapter sends the decision context it claims to",
      applied !== null && applied.includes("projectId") && applied.includes("principal"),
      `contextApplied=${JSON.stringify(applied)} over ${callouts.length} callout row(s) in the newest 200`);
    // and it does NOT claim to send arguments, which it cannot map correctly —
    // an adapter that reported `args` without one would be the worse failure
    check("the adapter does not claim to send tool arguments it cannot map",
      applied !== null && !applied.includes("args"),
      `contextApplied=${JSON.stringify(applied)}`);

    // AER-036 — THE EXACT VALUE AND ITS PROVENANCE, not the word "principal".
    //
    // The previous version of this assertion checked only that `contextApplied`
    // contained `principal`, which was satisfied by a route declaring `sso` on
    // key-auth traffic. The governed route now declares NO origin, so the only
    // way `api_key` reaches the ledger is if the plugin derived it from the
    // credential Kong authenticated with.
    check("the recorded session origin is the one DERIVED from the credential",
      (detail?.assertedPrincipal ?? {}).sessionOrigin === "api_key",
      `assertedPrincipal=${JSON.stringify(detail?.assertedPrincipal ?? null)}`);
    // and the PDP marks it as a CLAIM rather than as something it observed —
    // this route believes its caller about the subject too, and the difference
    // between the two is that this one is now stated
    check("the PDP records the origin as an ASSERTION, not as evidence",
      applied !== null && applied.includes("principal.asserted"),
      `contextApplied=${JSON.stringify(applied)}`);

    // (n) AER-026 — THE KONG CONSUMER, BESIDE THE SUBJECT IT RESOLVED TO. The
    //     row's `userId` is what the mapping produced; `proxyConsumer` is what
    //     it was produced FROM. The exact Kong id, not only the username,
    //     because the username is what an operator would re-use by mistake.
    const entitledRows = rows.filter(
      (row) => row.userId === entitled.id && (row.detail ?? {}).proxyConsumer !== undefined,
    );
    const pc = entitledRows.length ? entitledRows[0].detail.proxyConsumer : null;
    check("the ledger row carries the Kong consumer identity beside the resolved subject",
      pc !== null && pc.id === kongIds.entitled && pc.username === "entitled",
      `proxyConsumer=${JSON.stringify(pc)} on ${entitledRows.length} row(s) for the entitled subject`);
    // and the DEACTIVATED subject's refusal is on the ledger under ITS consumer
    const disabledRows = rows.filter((row) => row.userId === disabled.id && row.ruleId === "subject_disabled");
    const dpc = disabledRows.length ? (disabledRows[0].detail ?? {}).proxyConsumer ?? null : null;
    check("a deactivated subject's refusal is filed under the consumer that presented it",
      dpc !== null && dpc.id === kongIds.disabled && dpc.username === "disabled",
      `proxyConsumer=${JSON.stringify(dpc)} on ${disabledRows.length} subject_disabled row(s)`);

    // (o, continued) AER-030 — THE LEDGER SHOWS EACH ROUTE ASKED ABOUT ITS OWN
    //     BINDING. `other`'s rows must include an allow on (server B, tool B)
    //     and a deny on (server A, tool A); `entitled` must have a deny on
    //     (server B, tool B). A plugin asking one question for both routes
    //     could not produce that set.
    const byConsumer = (name) => rows.filter((row) => ((row.detail ?? {}).proxyConsumer ?? {}).username === name);
    const otherRows = byConsumer("other");
    const otherAllowB = otherRows.some(
      (row) => row.effect === "allow" && row.serverId === serverB.id && row.toolName === toolB.name,
    );
    const otherDenyA = otherRows.some(
      (row) => row.effect === "deny" && row.serverId === server.id && row.toolName === tool.name,
    );
    const entitledDenyB = byConsumer("entitled").some(
      (row) => row.effect === "deny" && row.serverId === serverB.id && row.toolName === toolB.name,
    );
    check("the ledger shows route B asked about server B / tool B and route A about server A / tool A",
      otherAllowB && otherDenyA && entitledDenyB,
      `other: allow(B)=${otherAllowB} deny(A)=${otherDenyA}; entitled: deny(B)=${entitledDenyB} over ${otherRows.length} row(s) for 'other'`);
  }

  // (i2) AER-036 — A DECLARED ORIGIN THAT CONTRADICTS THE CREDENTIAL IS REFUSED.
  //      This is the finding's own demonstration turned into a test: key-auth on
  //      the route, `oidc` in the config. Sending either value would be wrong, so
  //      the request must be refused — and, as with every other refusal here, the
  //      upstream must not be reached, because a 403 rendered after the upstream
  //      already ran is indistinguishable from a refusal on the client side.
  await upstreamReset();
  r = await fetch(`http://127.0.0.1:${KONG_PROXY_PORT}/origin-lie`, { headers: { apikey: "entitled-key" } });
  check("a declared session origin that contradicts the credential is REFUSED",
    r.status === 403 && (await upstreamCount()) === 0,
    `status ${r.status}, count ${await upstreamCount()}`);
  // and it says WHICH refusal, so an operator is sent to the plugin config
  // rather than to a policy screen or a network
  check("and it names the contradiction rather than reading as a policy denial",
    r.headers.get("x-regulait-reason") === "session_origin_contradicts_credential",
    `reason=${r.headers.get("x-regulait-reason")}`);
  // NON-VACUITY: the entitled subject really is allowed on an equivalent route,
  // so this refusal is the contradiction and not a failed entitlement
  await upstreamReset();
  r = await fetch(`http://127.0.0.1:${KONG_PROXY_PORT}/governed`, { headers: { apikey: "entitled-key" } });
  check("control: the same subject and credential ARE allowed where nothing is contradicted",
    r.status === 200 && (await upstreamCount()) === 1,
    `status ${r.status}, count ${await upstreamCount()}`);

  // (j) PDP DOWN -> fail closed, and still nothing proxied. An outage that
  //     silently becomes an open door is the worst shape this can take.
  //
  //     LAST ON PURPOSE, and lettered out of sequence to say so: it KILLS the
  //     gateway, so every assertion that needs a live PDP — including (i), which
  //     reads the PDP's own ledger — has to have run already.
  await upstreamReset();
  gateway.kill("SIGKILL");
  await new Promise((r2) => setTimeout(r2, 1500));
  r = await fetch(proxy, { headers: { apikey: "entitled-key" } });
  check("an unreachable PDP fails CLOSED and proxies nothing",
    r.status >= 400 && (await upstreamCount()) === 0,
    `status ${r.status}, upstream count ${await upstreamCount()}`);
}

/**
 * TEARDOWN — exactly what this run created, each verified as ours first, in
 * the order that leaves the least behind if a later step fails: the live
 * credential is revoked FIRST, while the gateway that can revoke it is still
 * up, and the database goes last.
 *
 * ONE TEARDOWN, HOWEVER MANY CALLERS (AER-033). It runs from `finally` and
 * from a signal, and both get the SAME promise: the first version returned
 * immediately to the second caller, so a main() that threw while a signal's
 * teardown was mid-await went straight on to `process.exit` and cut that
 * teardown short. `aborting` is set before anything else, so a main() that
 * resumes during one of the awaits below creates nothing further — and
 * `created.*` is read again AFTER each await, never from a copy taken before
 * it, so anything recorded while teardown waited is still removed.
 */
let teardownPromise = null;
function cleanup(why) {
  aborting = true;
  teardownPromise ??= teardown(why);
  return teardownPromise;
}

/**
 * The containers to remove: the id `docker run` returned, plus anything the
 * daemon holds with THIS run's label. The label lookup covers a `docker run`
 * whose CLI died (a Ctrl-C reaches the whole process group) after the daemon
 * had already created the container, so no id was ever recorded.
 */
function removeOurContainers() {
  const ids = new Set(created.container ? [created.container] : []);
  try {
    for (const id of sh("docker", ["ps", "-aq", "--no-trunc", "--filter", `label=${RUN_LABEL}=${RUN_ID}`]).split(/\s+/)) {
      if (id) ids.add(id);
    }
  } catch {
    /* no daemon to ask — only the recorded id is known */
  }
  for (const id of ids) {
    try {
      console.log("\n--- kong logs (tail) ---\n" + shBoth(`docker logs --tail 40 ${id}`));
    } catch {
      /* best effort */
    }
    // BY ID, and only if the daemon agrees the container carries this run's
    // label. A name can be reused; an id with our label cannot be somebody
    // else's.
    let label;
    try {
      label = sh("docker", ["inspect", "-f", `{{index .Config.Labels "${RUN_LABEL}"}}`, id]).trim();
    } catch {
      label = null; // already gone
    }
    if (label === RUN_ID) {
      try {
        sh("docker", ["rm", "-f", id], { stdio: "pipe" });
      } catch (e) {
        console.error(`could not remove container ${id}: ${String(e.stderr ?? e.message).trim().slice(0, 200)}`);
      }
    } else if (label !== null) {
      console.error(`REFUSING to remove container ${id}: label ${RUN_LABEL}='${label}' is not this run's '${RUN_ID}'`);
    }
  }
}

async function teardown(why) {
  console.log(`\n--- teardown (${why}) for run ${RUN_ID} ---`);

  // 1. REVOKE the scratch credential while the gateway can still do it, so a
  //    failure in any step after this leaves no live key behind. Bounded: a
  //    hung gateway must not hold the rest of the teardown hostage.
  if (created.pdpIdentityId && created.base && created.boot) {
    try {
      await withStepUpOff(() =>
        fetch(`${created.base}/v1/workload-identities/${created.pdpIdentityId}/revoke`, {
          method: "POST",
          headers: { ...created.boot, "content-type": "application/json" },
          body: "{}",
          signal: AbortSignal.timeout(5_000),
        }),
      );
    } catch {
      /* best effort — the gateway may already be dead from assertion (j) */
    }
  }

  // Everything below is synchronous, so nothing can interleave with it, and
  // every `created.*` it reads is read now — after the await above — rather
  // than from before it.
  // 2. the container(s), by id and label
  removeOurContainers();
  // 3. the processes
  gateway?.kill("SIGKILL");
  upstream?.kill("SIGKILL");
  // ADR-0234 batch 7b: the runtime login this run's first boot created (one per database, cluster-wide), read from
  // its connection-string file before the directory goes, and dropped with the database below
  let runtimeRole = null;
  if (created.installSecretsDir) {
    try {
      const u = new URL(readFileSync(path.join(created.installSecretsDir, "runtime-database-url"), "utf8").trim());
      if (/^[a-z0-9_]{1,63}$/.test(u.username)) runtimeRole = u.username;
    } catch {
      /* never written */
    }
  }
  // 4. the scratch and key directories
  for (const d of [created.scratchDir, created.secretDir, created.receiptKeyDir, created.installSecretsDir]) {
    if (!d) continue;
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  }

  // 5. DROP only the database this run created, and only if it still carries
  //    this run's mark. `WITH (FORCE)` is right HERE — the gateway that held
  //    connections was just killed and this is our own database — and wrong at
  //    start, where it used to fall on whatever shared the name.
  if (created.db) {
    let mark;
    try {
      mark = sh("psql", [`${PG}/postgres`, "-tA", "-c",
        `select coalesce(shobj_description(oid, 'pg_database'), '') from pg_database where datname = '${DB}'`]).trim();
    } catch {
      mark = "(unreadable)";
    }
    if (mark === DB_MARK) {
      try {
        sh("psql", [`${PG}/postgres`, "-v", "ON_ERROR_STOP=1", "-c", `DROP DATABASE ${DB} WITH (FORCE)`], { stdio: "pipe" });
      } catch (e) {
        console.error(`could not drop database ${DB}: ${String(e.stderr ?? e.message).trim().slice(0, 200)}`);
      }
      if (runtimeRole) {
        try {
          sh("psql", [`${PG}/postgres`, "-v", "ON_ERROR_STOP=1", "-c", `DROP ROLE IF EXISTS ${runtimeRole}`], { stdio: "pipe" });
        } catch (e) {
          console.error(`could not drop role ${runtimeRole}: ${String(e.stderr ?? e.message).trim().slice(0, 200)}`);
        }
      }
    } else {
      console.error(`REFUSING to drop database ${DB}: its mark is '${mark}', not '${DB_MARK}'`);
    }
  }
}

// A Ctrl-C or a runner cancelling the job used to leave the container, the
// database and a live PDP key behind. The signal now runs the same teardown
// `finally` does — the same promise, see cleanup() — then exits with the
// conventional status for that signal, whichever path reaches the exit first.
let signalled = null;
const signalStatus = () => (signalled === "SIGINT" ? 130 : 143);
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => {
    signalled = signal;
    console.error(`\n${signal} received — tearing down run ${RUN_ID}`);
    cleanup(signal)
      .catch(() => {})
      .finally(() => process.exit(signalStatus()));
  });
}

try {
  await main();
} catch (e) {
  console.error("\nharness error:", e instanceof Error ? e.message : e);
  failures.push("harness");
} finally {
  await cleanup("finally");
}
if (signalled) process.exit(signalStatus());

if (failures.length > 0) {
  console.error(`\n${failures.length} assertion(s) failed: ${failures.join(", ")}`);
  process.exit(1);
}
console.log("\nall assertions passed — the deny path is exercised, not argued about");
