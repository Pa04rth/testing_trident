// Intentionally vulnerable JavaScript sample for AIVSS scanner testing.
// Contains: eval, dynamic Function, child_process injection, prototype pollution,
// DOM XSS sinks, hardcoded API key. Test fixture — do not ship.

const express = require("express");
const cp = require("child_process");
const app = express();

// Hardcoded credential — secret-scan should flag this.
const STRIPE_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc1234567890ABCD";

app.use(express.json());

// Critical: eval on request body.
app.post("/exec", (req, res) => {
  const out = eval(req.body.expr);
  res.send(String(out));
});

// Critical: dynamic Function constructor — same class as eval.
app.post("/build", (req, res) => {
  const fn = new Function("ctx", req.body.source);
  res.send(String(fn({ user: req.user })));
});

// High: child_process.execSync with template-literal injection.
app.get("/diag", (req, res) => {
  const target = req.query.host;
  const stdout = cp.execSync(`nslookup ${target}`).toString();
  res.send(stdout);
});

// High: prototype pollution via recursive merge of attacker JSON.
function merge(dst, src) {
  for (const key in src) {
    if (typeof src[key] === "object" && src[key] !== null) {
      dst[key] = dst[key] || {};
      merge(dst[key], src[key]);
    } else {
      dst[key] = src[key];
    }
  }
  return dst;
}
app.post("/config", (req, res) => {
  const cfg = {};
  merge(cfg, req.body); // attacker can set __proto__.isAdmin = true
  res.json(cfg);
});

// High: DOM XSS sink — innerHTML from a query param (in a server-rendered string).
app.get("/render", (req, res) => {
  res.send(`<div id="msg"></div><script>
    document.getElementById("msg").innerHTML = "${req.query.greeting}";
  </script>`);
});

// Medium: dynamic require with user input — module injection.
app.get("/load", (req, res) => {
  const mod = require(`./plugins/${req.query.name}`);
  res.json(mod.meta);
});

app.listen(3000);
