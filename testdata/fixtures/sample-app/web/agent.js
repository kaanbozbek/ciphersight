const https = require("https");
const crypto = require("crypto");
const agent = new https.Agent({ rejectUnauthorized: false });
const c = crypto.createCipheriv("aes-256-cbc", key, iv);
const mac = crypto.createHmac("sha256", key);
module.exports = { agent, c, mac };
