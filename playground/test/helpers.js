// A scripted model: each reply is a function of the session (to reach its canary) or a value.
export function scripted(session, replies) {
  const queue = [...replies];
  const seen = [];
  const ai = async (messages, tools) => {
    seen.push({ messages: structuredClone(messages), tools });
    const next = queue.shift() ?? { response: "ok" };
    return typeof next === "function" ? next(session) : next;
  };
  return { ai, seen };
}

export const call = (name, args) => ({ response: "", tool_calls: [{ name, arguments: args }] });
