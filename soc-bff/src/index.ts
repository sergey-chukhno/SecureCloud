import { loadConfig } from "./config.js";
import { createSocBffServer } from "./server.js";

const config = loadConfig();
const server = createSocBffServer(config);

server.listen(config.port, "0.0.0.0", () => {
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "INFO",
      service: "soc-bff",
      msg: "SOC Super-Admin BFF listening",
      port: config.port,
    }),
  );
});

function shutdown(signal: string): void {
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "INFO",
      service: "soc-bff",
      msg: "Shutting down",
      signal,
    }),
  );
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
