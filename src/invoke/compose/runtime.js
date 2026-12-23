const console = {
  log() {},
  info() {},
  warn() {},
  error() {},
  debug() {},
};

function __voleCompose(input) {
  if (typeof main !== "function") {
    throw new Error("main function is required");
  }
  const result = main(input[0], input[1]);
  if (result === null || typeof result !== "object" || Array.isArray(result)) {
    throw new Error("main must return a configuration");
  }
  // Charge the expanded JSON tree before serialization. Aliased subtrees may
  // appear more than once, cycles and values silently omitted by JSON may not.
  const active = new Set();
  let remaining = 8 * 1024 * 1024;
  let nodes = 0;
  function visit(v, depth) {
    if (depth > 64 || ++nodes > 400000) throw new Error("result structure limit");
    if (v === null || typeof v === "boolean") {
      remaining -= 5;
    } else if (typeof v === "number") {
      if (
        !Number.isFinite(v) ||
        (Number.isInteger(v) && !Number.isSafeInteger(v)) ||
        Object.is(v, -0)
      ) {
        throw new Error("invalid number");
      }
      remaining -= String(v).length;
    } else if (typeof v === "string") {
      remaining -= JSON.stringify(v).length;
    } else {
      if (!v || typeof v !== "object" || active.has(v)) {
        throw new Error("invalid result value");
      }
      active.add(v);
      remaining -= 2;
      if (Array.isArray(v)) {
        if (v.length > 400000) throw new Error("array limit");
        for (let i = 0; i < v.length; i++) {
          remaining--;
          visit(v[i], depth + 1);
        }
      } else {
        if (Object.getPrototypeOf(v) !== Object.prototype) {
          throw new Error("record required");
        }
        for (const key of Object.keys(v)) {
          // YAML merge keys were consumed when the source was read.
          // Reintroducing one here would give the host a different configuration.
          if (key === "<<") throw new Error("reserved YAML merge key");
          remaining -= JSON.stringify(key).length + 2;
          visit(v[key], depth + 1);
        }
      }
      active.delete(v);
    }
    if (remaining < 0) throw new Error("result byte limit");
  }
  visit(result, 0);
  return JSON.stringify(result);
}
