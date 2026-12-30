const path = require("node:path");

module.exports = {
  mode: "production",
  target: "web",
  entry: "./shared/browser-entry.mjs",
  output: { path: path.resolve(__dirname, "dist"), filename: "bundle.js" },
};
