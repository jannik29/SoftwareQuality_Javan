// Fuehrt alle Angriffe gegen alle Schutzmodi in echten Browsern aus.
// Start: node messung.mjs   (benoetigt Node >= 22, Python 3, Chrome und/oder Firefox)
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const HIER = import.meta.dirname;
const warte = (ms) => new Promise((r) => setTimeout(r, ms));
const BROWSER = {
  Chrome: process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  Firefox: process.env.FIREFOX ?? "/Applications/Firefox.app/Contents/MacOS/firefox",
};
const ANGRIFFE = {
  "POST cross-site": "http://127.0.0.1:9000/post",
  "GET cross-site": "http://127.0.0.1:9000/get",
  "POST same-site": "http://localhost:9000/post",
};
// [Bezeichnung, Modus, Alter des Cookies in Sekunden]
const FAELLE = [
  ["ohne Attribut, Cookie frisch", "ohne", 0],
  ["ohne Attribut, Cookie > 2 min", "ohne", 130],
  ["SameSite=Lax", "lax", 0],
  ["SameSite=Strict", "strict", 0],
  ["HMAC-Token", "token", 0],
  ["Fetch Metadata", "fetch", 0],
  ["Kombination", "kombi", 0],
];

function verbinde(url) {
  return new Promise((ok, fehler) => {
    const ws = new WebSocket(url);
    const offen = new Map();
    let id = 0;
    ws.onerror = fehler;
    ws.onmessage = ({ data }) => {
      const n = JSON.parse(data);
      if (!offen.has(n.id)) return;
      const [gut, schlecht] = offen.get(n.id);
      offen.delete(n.id);
      n.error ? schlecht(new Error(JSON.stringify(n))) : gut(n.result);
    };
    ws.onopen = () => ok((method, params = {}) => new Promise((gut, schlecht) => {
      offen.set(++id, [gut, schlecht]);
      ws.send(JSON.stringify({ id, method, params }));
    }));
  });
}

async function versuche(fn) {
  for (let i = 0; i < 60; i++) {
    try { return await fn(); } catch { await warte(250); }
  }
  throw new Error("Browser antwortet nicht");
}

async function starte(name) {
  const profil = mkdtempSync(join(tmpdir(), "csrf-demo-"));
  const port = name === "Chrome" ? 9333 : 9334;
  const args = name === "Chrome"
    ? ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${profil}`, "--no-first-run", "about:blank"]
    : ["--headless", "--remote-debugging-port", `${port}`, "--profile", profil, "--no-remote", "about:blank"];
  const prozess = spawn(BROWSER[name], args, { stdio: "ignore" });
  let gehe, lies, version;
  if (name === "Chrome") {
    const tabs = await versuche(async () => {
      const t = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).filter((x) => x.type === "page");
      if (!t.length) throw 0;
      return t;
    });
    const sende = await verbinde(tabs[0].webSocketDebuggerUrl);
    version = (await sende("Browser.getVersion")).product;
    gehe = (url) => sende("Page.navigate", { url });
    lies = async (js) => (await sende("Runtime.evaluate", { expression: js })).result.value;
  } else {
    const sende = await versuche(() => verbinde(`ws://127.0.0.1:${port}/session`));
    const s = await sende("session.new", { capabilities: {} });
    version = `Firefox/${s.capabilities.browserVersion}`;
    const context = (await sende("browsingContext.getTree")).contexts[0].context;
    gehe = (url) => sende("browsingContext.navigate", { context, url, wait: "complete" });
    lies = async (js) => (await sende("script.evaluate", {
      expression: js, target: { context }, awaitPromise: false,
    })).result.value;
  }
  const ende = async () => {
    prozess.kill();
    await warte(1500);
    rmSync(profil, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  };
  return { gehe, lies, version, ende };
}

const angreifer = spawn("python3", [join(HIER, "angreifer.py")], { stdio: "ignore" });
const ergebnis = { datum: new Date().toISOString().slice(0, 10), browser: {}, zeilen: [] };
try {
  for (const name of Object.keys(BROWSER).filter((n) => existsSync(BROWSER[n]))) {
    const b = await starte(name);
    ergebnis.browser[name] = b.version;
    try {
      for (const [titel, modus, alter] of FAELLE) {
        const app = spawn("python3", [join(HIER, "opfer_app.py"), modus], { stdio: "ignore" });
        await warte(700);
        const email = async () => {
          await b.gehe("http://localhost:8000/");
          await warte(500);
          return b.lies("document.querySelector('#email')?.textContent ?? 'FEHLER'");
        };
        try {
          for (const [angriff, url] of Object.entries(ANGRIFFE)) {
            await b.gehe("http://localhost:8000/login");
            await warte(500);
            if ((await email()) !== "opfer@example.org") throw new Error("Anmeldung fehlgeschlagen");
            await warte(alter * 1000);
            await b.gehe(url);
            await warte(1000);
            const antwort = await b.lies("document.body.innerText.trim()");
            const danach = await email();
            const zeile = { browser: name, schutz: titel, angriff, erfolgreich: danach === "angreifer@evil.example", antwort };
            ergebnis.zeilen.push(zeile);
            console.log(name, "|", titel, "|", angriff, "|", zeile.erfolgreich ? "ERFOLG" : "abgewehrt", "|", antwort);
          }
          // Gegenprobe: das echte Formular muss weiterhin funktionieren
          await b.gehe("http://localhost:8000/login");
          await warte(500);
          await email();
          await b.lies("document.forms[0].querySelector('button').click()");
          await warte(1000);
          const legitim = (await email()) === "neu@example.org";
          ergebnis.zeilen.push({ browser: name, schutz: titel, angriff: "legitime Nutzung", erfolgreich: legitim });
          console.log(name, "|", titel, "| legitime Nutzung |", legitim ? "ok" : "DEFEKT");
        } finally {
          app.kill();
          await warte(300);
        }
      }
    } finally {
      await b.ende();
    }
  }
} finally {
  angreifer.kill();
}
writeFileSync(join(HIER, "ergebnisse.json"), JSON.stringify(ergebnis, null, 2) + "\n");
