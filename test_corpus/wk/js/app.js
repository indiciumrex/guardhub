// weak_signing_keys lab: the real express-session, cookie-parser and cookie-session, one small site per
// port (nginx/wk.conf). Lab network only.
const crypto = require("node:crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const cookieSession = require("cookie-session");
const expressSession = require("express-session");

const FLAGS = { httpOnly: true, secure: true, sameSite: "lax" };
const OWN = crypto.randomBytes(32).toString("hex"); // a key of the site's own
const page = (body) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Notes</title></head><body><h1>Notes</h1>${body}</body></html>`;

function site(port, setUp) {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", true); // nginx terminates TLS
  setUp(app);
  app.listen(port);
}
const session = (secret) =>
  expressSession({ secret, resave: false, saveUninitialized: true, cookie: FLAGS });
const home = (body = "") => (req, res) => res.send(page(body));

site(9001, (app) => app.use(session("keyboard cat")).get("/", home()));
site(9002, (app) =>
  app.use(cookieParser("secret")).get("/", (req, res) => {
    res.cookie("theme", "blue", { ...FLAGS, signed: true });
    res.send(page(""));
  }),
);
site(9003, (app) => {
  app.get("/", home('<a href="/account/login">Sign in</a>'));
  app.get("/account/login", session("your-secret-key"), home("<p>Sign in</p>"));
});
const counted = (req, res) => {
  req.session.visitor = 7;
  res.send(page(""));
};
site(9004, (app) => app.use(cookieSession({ name: "notes", keys: ["secret"], ...FLAGS })).get("/", counted));
site(9005, (app) => {
  app.use(session(OWN));
  app.get("/", (req, res) => {
    res.cookie("theme", "blue", FLAGS);
    res.send(page(""));
  });
});
site(9006, (app) => app.use(cookieSession({ name: "notes", keys: [OWN], ...FLAGS })).get("/", counted));
