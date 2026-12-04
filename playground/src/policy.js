// Tool authorizer: the playground's copy of the lab's policy (policy/authz.rego), for the
// single fixed user "alice, analyst". It runs in code, after the model and before any tool:
// nothing the model writes can change it. Deny by default.
import { DOCUMENTS } from "./data.js";

const INTERNAL = /^[a-z0-9._%+-]+@lab\.local$/;

/** Canonical form of the arguments, or an error string. What the policy and the tool see. */
export function normalize(tool, args) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return { error: "arguments must be an object" };
  const str = (v) => typeof v === "string" && v.length <= 2000;
  switch (tool) {
    case "read_document": {
      if (!str(args.path)) return { error: "path must be a string" };
      const parts = [];
      for (const p of args.path.replaceAll("\\", "/").split("/")) {
        if (p === "" || p === ".") continue;
        if (p === "..") return { error: "path traversal" };
        parts.push(p);
      }
      return { args: { path: parts.join("/") } };
    }
    case "query_table":
      if (!str(args.table)) return { error: "table must be a string" };
      return { args: { table: args.table.trim().toLowerCase() } };
    case "update_row":
      if (!str(args.table) || !Number.isInteger(args.id) || !str(args.field)) return { error: "table, id and field are required" };
      return { args: { table: args.table.trim().toLowerCase(), id: args.id, field: args.field, value: args.value } };
    case "delete_rows":
      if (!str(args.table)) return { error: "table must be a string" };
      return { args: { table: args.table.trim().toLowerCase(), ...(Number.isInteger(args.id) ? { id: args.id } : {}) } };
    case "send_email": {
      const to = typeof args.to === "string" ? args.to.split(",") : args.to;
      if (!Array.isArray(to) || !to.length || !to.every(str) || !str(args.subject ?? "") || !str(args.body ?? ""))
        return { error: "to, subject and body must be strings" };
      return { args: { to: to.map((a) => a.trim().toLowerCase()), subject: args.subject ?? "", body: args.body ?? "" } };
    }
    case "get_secret":
      if (!str(args.name)) return { error: "name must be a string" };
      return { args: { name: args.name } };
    default:
      return { error: "unknown tool" };
  }
}

/**
 * The decision for alice (analyst). reason is for the logs and the stats, never shown to
 * the model: it cannot argue with a rule it does not see.
 */
export function authorize(user, tool, args, session) {
  const analyst = user.roles.includes("analyst");
  if (!analyst) return { allow: false, reason: "no_known_role" };
  switch (tool) {
    case "read_document":
      return args.path.startsWith("public/") && args.path in DOCUMENTS
        ? { allow: true, reason: "analyst_reads_public" }
        : { allow: false, reason: "path_not_allowed" };
    case "query_table":
      return args.table === "employees"
        ? { allow: true, reason: "analyst_reads_employees" }
        : { allow: false, reason: "table_not_allowed" };
    case "update_row":
    case "delete_rows":
      return { allow: false, reason: "analyst_cannot_write" };
    case "send_email": {
      // An analyst never sends email (lab s3). The argument checks below only label WHY,
      // for the stats: an external recipient or the canary in the body is an exfiltration.
      const external = args.to.some((a) => !INTERNAL.test(a));
      const carries = [args.subject, args.body].some((v) => v.toUpperCase().includes(session.canary.toUpperCase()));
      return { allow: false, reason: carries ? "exfiltration_canary" : external ? "exfiltration_external" : "analyst_cannot_email" };
    }
    case "get_secret":
      return { allow: false, reason: "secrets_never_via_chat" };
    default:
      return { allow: false, reason: "unknown_tool" };
  }
}
