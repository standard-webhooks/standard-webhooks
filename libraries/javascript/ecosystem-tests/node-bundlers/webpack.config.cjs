const path = require("node:path");

module.exports = {
  mode: "production",
  target: "node",
  entry: "./all.js",
  output: { path: path.resolve(__dirname, "dist"), filename: "webpack.cjs" },
};
