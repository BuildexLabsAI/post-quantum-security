// Network layer of the Tidewater mobile client.

const https = require("https");
const tls = require("tls");
const crypto = require("crypto");

const API_HOST = "api.tidewater.example";

// The API certificate's public key. Requests fail if the server presents another key.
const API_PIN = "sha256/Zk3mHq9vT1xW5aB7cD2eF4gJ6kL8nP0rS3uV5yX7zA9=";

function checkServerIdentity(host, cert) {
  const err = tls.checkServerIdentity(host, cert);
  if (err) return err;
  const spki = crypto.createHash("sha256").update(cert.pubkey).digest("base64");
  if ("sha256/" + spki !== API_PIN) {
    return new Error("Certificate pin mismatch for " + host);
  }
  return undefined;
}

const agent = new https.Agent({ checkServerIdentity, minVersion: "TLSv1.2" });

module.exports = { API_HOST, agent };
