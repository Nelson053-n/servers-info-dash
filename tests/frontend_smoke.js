// Loads index.html + app.js + views.js in jsdom and fails on any runtime error — the
// check a plain `node --check` cannot do (e.g. a variable read before its
// `let`). Needs node and jsdom:
//   npm ci && npm run test:frontend
// Pass a URL as the first argument to check a live deployment instead.
const { JSDOM, VirtualConsole } = require("jsdom");
const fs = require("fs");
const path = require("path");
const root = path.join(__dirname, "..", "app", "static") + path.sep;
const live = process.argv[2];  // e.g. https://host:4443/ (self-signed: NODE_TLS_REJECT_UNAUTHORIZED=0)

async function load() {
  const read = async src => {
    if (!live) return fs.readFileSync(path.join(root, path.basename(src.split("?")[0])), "utf8");
    const response = await fetch(new URL(src, live));
    if (!response.ok) throw new Error(src + " returned HTTP " + response.status);
    return response.text();
  };
  let html = await read(live ? "/" : "index.html");
  const scripts = [...html.matchAll(/<script src="(\/static\/(app|views)\.js[^"]*)"><\/script>/g)];
  if (scripts.map(match => match[2]).join(",") !== "app,views") {
    throw new Error("Expected app.js followed by views.js");
  }
  for (const [tag, src] of scripts) {
    const js = await read(src);
    html = html.replace(tag, () => "<script>" + js.replace(/<\/script/gi, "<\\/script") + "</script>");
  }
  return html;
}

load().then(run).catch(e => { console.error("load failed:", e.message); process.exit(2); });

function run(html) {
const errors = [];
const vc = new VirtualConsole();
vc.on("jsdomError", e => errors.push(String(e.message || e)));
vc.on("error", (...a) => errors.push(a.join(" ")));
const dom = new JSDOM(html, { runScripts: "dangerously", url: "https://dash.test/", virtualConsole: vc,
  beforeParse(w) {
    w.fetch = async (url) => ({ ok: true, status: 200, json: async () => {
      if (String(url).includes("/api/auth/status")) return { has_password: true, logged_in: false };
      return { servers: [], generated_at: null };
    }, headers: new Map() });
    w.localStorage.clear();
  } });
setTimeout(() => {
  const d = dom.window.document;
  const ovl = d.getElementById("loginOverlay");
  console.log("errors:", errors.length ? errors : "none");
  console.log("login overlay visible:", ovl && !ovl.classList.contains("hidden"));
  console.log("login button text:", d.getElementById("loginBtn").textContent);
  console.log("rows tbody present:", !!d.getElementById("rows"));
  dom.window.clearInterval(dom.window.__di);
  process.exit(errors.length ? 1 : 0);
}, 500);
}
