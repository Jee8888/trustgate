// Single configuration file for production and local origins.
export const CONFIG = {
  production: {
    trustgate: "https://trustgate.meridianassurance.org",
    peer1: "https://peer-1.meridianassurance.org",
    peer2: "https://peer-2.meridianassurance.org",
    peer3: "https://peer-3.meridianassurance.org",
    issuer: "https://meridianassurance.org/demo"
  },
  local: {
    trustgate: "http://localhost:8080",
    peer1: "http://localhost:8081",
    peer2: "http://localhost:8082",
    peer3: "http://localhost:8083",
    issuer: "http://localhost:8084"
  },
  // 'auto' uses local origins on localhost and production origins elsewhere.
  mode: "auto"
};

export function getMode() {
  if (CONFIG.mode === "local" || CONFIG.mode === "production") return CONFIG.mode;
  if (typeof location !== "undefined") {
    return ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname) ? "local" : "production";
  }
  return "local";
}

export function getOrigins() {
  return CONFIG[getMode()];
}
