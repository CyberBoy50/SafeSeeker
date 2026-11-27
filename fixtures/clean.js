// CLEAN fixture -- safe equivalents. The scanner should report ZERO
// findings on this file.
const crypto = require("crypto");

const out = document.getElementById("out");
out.textContent = "Hello, world";

const data = JSON.parse('{"ok": true}');
const token = crypto.randomBytes(32).toString("hex");

fetch("https://api.example.com/data").then((r) => r.json());

const userId = 7;
db.query("SELECT * FROM users WHERE id = ?", [userId]);

const { execFile } = require("child_process");
execFile("ls", ["-l"], (err, stdout) => {
  if (!err) console.log(stdout);
});

const hash = crypto.createHash("sha256").update("x").digest("hex");
console.log("done");
