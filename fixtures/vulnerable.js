// VULNERABLE fixture -- intentionally unsafe JS/TS. Test data only.
const userInput = location.search;
const name = new URLSearchParams(location.search).get("name");

document.getElementById("out").innerHTML = userInput;           // X-01
const el = document.createElement("div");
el.outerHTML = "<b>" + userInput + "</b>";                      // X-06
document.write(userInput);                                      // X-04
el.insertAdjacentHTML("beforeend", userInput);                  // X-05
$("#out").html(userInput);                                      // X-07
eval(userInput);                                                // X-14
const fn = new Function("return " + userInput);                 // X-15

// SQL built from a template literal and concatenation.
const q1 = `SELECT * FROM users WHERE id = ${userInput}`;       // Q-02
const q2 = "SELECT * FROM users WHERE id = " + userId;             // Q-01
db.query("SELECT * FROM t WHERE x = '" + userInput + "'");      // Q-12

// Command injection and weak crypto.
const child_process = require("child_process");
child_process.exec("ls " + userInput);                              // C-01
const crypto = require("crypto");
const token = "tok-" + Math.random();                           // K-06
const hash = crypto.createHash("md5").update("x").digest("hex");// K-01
const cipher = crypto.createCipher("aes-128-ecb", "key");       // K-05 + K-11
const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });   // K-10

// SSRF, open redirect, reflected output, secrets in storage.
fetch(`https://internal/api/${userInput}`);                     // T-01
const axios = require("axios");
axios.get(userInput);                                           // T-02
const fs = require("fs");
fs.readFile(req.query.file, () => {});                          // T-06
app.get("/go", (req, res) => {
  res.redirect(req.query.next);                                 // T-03
  res.send(req.query.name);                                     // W-09
  res.setHeader("X-Powered-By", "Express");                     // W-08
});
localStorage.setItem("auth_token", "abc123");                   // M-09
const apiKey = "sk-proj-abcdefghij1234567890KLMNOP";            // S-10
console.log("user password is", userInput);                     // W-11
fetch("http://api.example.com/data");                           // W-12

// React + Vue XSS.
const jsx = <div dangerouslySetInnerHTML={{ __html: userInput }} />; // X-02
// v-html="userInput"                                           // X-03
