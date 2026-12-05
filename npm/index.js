// Loads the native module for this platform (built with napi-rs).
const { platform, arch } = process;
module.exports = require(`./node/azmara5d.${platform}-${arch}-gnu.node`);
