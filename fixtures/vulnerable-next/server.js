const cors = require("cors");
const express = require("express");
const app = express();

app.use(cors({ origin: "*", credentials: true }));

app.get("/login", (req, res) => {
  res.cookie("sid", "token", { path: "/" });
  res.end("ok");
});

app.get("/q", (req, res) => {
  const q = req.query.q;
  // SQL built with string concatenation — intentional fixture
  const sql = "SELECT * FROM users WHERE name = '" + q + "'";
  res.end(sql);
});
