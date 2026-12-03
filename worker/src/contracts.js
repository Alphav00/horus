import { SILAS_VANCE_SCHEMA, SILAS_VANCE_SCHEMA_SHA256 } from "./contract-schema.js";
// Serves the SilasVanceAnswerSet JSON Schema at its $id. Read-only, no KV, no state.
// Any other path returns null so the caller's routing runs unchanged.
const CONTRACT_PATH = "/contracts/silas-vance-answers.schema.json";
function handleContracts(req) {
  if (new URL(req.url).pathname !== CONTRACT_PATH) return null;
  if (req.method !== "GET" && req.method !== "HEAD") {
    return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  return new Response(req.method === "HEAD" ? null : SILAS_VANCE_SCHEMA, {
    status: 200,
    headers: {
      "content-type": "application/schema+json; charset=utf-8",
      "access-control-allow-origin": "*",
      "cache-control": "public, max-age=300",
      etag: '"' + SILAS_VANCE_SCHEMA_SHA256 + '"',
    },
  });
}
export { handleContracts };
