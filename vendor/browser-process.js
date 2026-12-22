/* Lets the WalletConnect browser build read process.env. */
window.process = window.process || {
  env: { NODE_ENV: "production" },
  browser: true,
  version: "",
  versions: {},
  platform: "browser"
};
