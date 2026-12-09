// Only the validated main function can call these operations. The engine owns the input bridge.
function __voleIsASCII() { return undefined; }
function __voleReplaceASCIIAll() { return undefined; }
function __voleArray(value) {
  if (!Array.isArray(value) || value.length > __voleLimit) throw new Error("array required");
  return value;
}
function __voleArraySpread(value) {
  const list = __voleArray(value);
  __voleCharge(24 * list.length + 32);
  return list;
}
function __voleRecordSpread(value) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype) throw new Error("record required");
  __voleCharge(48 * Object.keys(value).length + 32);
  return value;
}
function __voleDelete(record, key) {
  __voleTick();
  key = __voleKey(key);
  if (!record || Object.getPrototypeOf(record) !== Object.prototype) throw new Error("record required");
  return delete record[key];
}
function __voleEach(list, method, callback) {
  if (!Array.isArray(list) || list.length > __voleLimit) throw new Error("array required");
  const length = list.length;
  const result = [];
  for (let i = 0; i < length; i++) {
    __voleTick();
    if (!Object.hasOwn(list, i)) continue;
    const item = list[i], value = callback(item);
    if (method === "find" && value) return item;
    if (method === "some" && value) return true;
    if (method === "every" && !value) return false;
    if (method === "map" || (method === "filter" && value)) {
      __voleCharge(24);
      result.push(method === "map" ? value : item);
    }
  }
  if (method === "find") return undefined;
  if (method === "every" || method === "some") return method === "every";
  return result;
}
function __volePrepend(list, items) {
  if (!Array.isArray(list) || items.length > 64 || list.length + items.length > __voleLimit)
    throw new Error("array limit");
  __voleCharge(24 * (items.length + list.length) + 32);
  return list.unshift(...items);
}
function __voleTest(pattern, text) {
  if (typeof text !== "string" || text.length > 8192) throw new Error("invalid match subject");
  __voleTick();
  return pattern.test(text);
}
function __voleCompose(input) {
  const result = main(input[0], input[1]);
  if (result === null || typeof result !== "object" || Array.isArray(result))
    throw new Error("main must return a configuration");
  // Charge the expanded JSON tree before serialization. Aliased subtrees may
  // appear more than once, cycles and values silently omitted by JSON may not.
  const active = new Set();
  let remaining = 8 * 1024 * 1024, nodes = 0;
  function visit(v, depth) {
    if ((++nodes & 127) === 0) __voleTick();
    if (depth > 64 || nodes > 400000) throw new Error("result structure limit");
    if (v === null || typeof v === "boolean") remaining -= 5;
    else if (typeof v === "number") {
      if (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v)) || Object.is(v, -0))
        throw new Error("invalid number");
      remaining -= String(v).length;
    } else if (typeof v === "string") remaining -= JSON.stringify(v).length;
    else {
      if (!v || typeof v !== "object" || active.has(v)) throw new Error("invalid result value");
      active.add(v);
      remaining -= 2;
      if (Array.isArray(v)) {
        if (v.length > 400000) throw new Error("array limit");
        for (let i = 0; i < v.length; i++) { remaining--; visit(v[i], depth + 1); }
      } else {
        if (Object.getPrototypeOf(v) !== Object.prototype) throw new Error("record required");
        for (const key of Object.keys(v)) {
          // YAML merge keys were consumed when the source/overrides were read.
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
