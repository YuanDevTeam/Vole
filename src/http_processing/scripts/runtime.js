(function (global) {
  "use strict";

  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_INV = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) B64_INV[B64.charCodeAt(i)] = i;

  function btoa(input) {
    const str = String(input);
    const bytes = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      if (c > 0xff) throw new Error("btoa: character out of Latin1 range");
      bytes[i] = c;
    }
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i];
      const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
      const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
      const n = (a << 16) | (b << 8) | c;
      out += B64[(n >> 18) & 63];
      out += B64[(n >> 12) & 63];
      out += i + 1 < bytes.length ? B64[(n >> 6) & 63] : "=";
      out += i + 2 < bytes.length ? B64[n & 63] : "=";
    }
    return out;
  }

  function atob(input) {
    const clean = String(input).replace(/[\t\n\f\r ]+/g, "");
    if (clean.length % 4 === 1) throw new Error("atob: invalid base64 length");
    let padded = clean;
    while (padded.length % 4 !== 0) padded += "=";
    let out = "";
    for (let i = 0; i < padded.length; i += 4) {
      const c0 = padded.charCodeAt(i);
      const c1 = padded.charCodeAt(i + 1);
      const c2 = padded.charCodeAt(i + 2);
      const c3 = padded.charCodeAt(i + 3);
      const a = c0 < 128 ? B64_INV[c0] : -1;
      const b = c1 < 128 ? B64_INV[c1] : -1;
      const c = c2 === 61 ? 0 : (c2 < 128 ? B64_INV[c2] : -1);
      const d = c3 === 61 ? 0 : (c3 < 128 ? B64_INV[c3] : -1);
      if (a < 0 || b < 0 || c < 0 || d < 0) throw new Error("atob: invalid base64 character");
      const n = (a << 18) | (b << 12) | (c << 6) | d;
      out += String.fromCharCode((n >> 16) & 0xff);
      if (c2 !== 61) out += String.fromCharCode((n >> 8) & 0xff);
      if (c3 !== 61) out += String.fromCharCode(n & 0xff);
    }
    return out;
  }

  class TextEncoder {
    encode(input = "") {
      const str = String(input);
      const out = [];
      for (let i = 0; i < str.length; i++) {
        let cp = str.charCodeAt(i);
        if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < str.length) {
          const lo = str.charCodeAt(i + 1);
          if (lo >= 0xdc00 && lo <= 0xdfff) {
            cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            i++;
          } else {
            cp = 0xfffd;
          }
        } else if (cp >= 0xd800 && cp <= 0xdfff) {
          cp = 0xfffd;
        }
        if (cp < 0x80) {
          out.push(cp);
        } else if (cp < 0x800) {
          out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
        } else if (cp < 0x10000) {
          out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
        } else {
          out.push(
            0xf0 | (cp >> 18),
            0x80 | ((cp >> 12) & 0x3f),
            0x80 | ((cp >> 6) & 0x3f),
            0x80 | (cp & 0x3f)
          );
        }
      }
      return new Uint8Array(out);
    }
  }

  class TextDecoder {
    constructor(label = "utf-8", options = {}) {
      const norm = String(label).trim().toLowerCase();
      if (norm !== "utf-8" && norm !== "utf8") {
        throw new RangeError("TextDecoder only supports utf-8");
      }
      this.fatal = Boolean(options && options.fatal);
    }
    decode(input) {
      if (input === undefined || input === null) return "";
      let bytes;
      if (input instanceof Uint8Array) {
        bytes = input;
      } else if (ArrayBuffer.isView(input)) {
        bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
      } else if (input instanceof ArrayBuffer) {
        bytes = new Uint8Array(input);
      } else {
        throw new TypeError("TextDecoder.decode expects an ArrayBuffer or view");
      }
      let out = "";
      for (let i = 0; i < bytes.length; ) {
        const b0 = bytes[i];
        if (b0 < 0x80) {
          out += String.fromCharCode(b0);
          i++;
        } else if ((b0 & 0xe0) === 0xc0 && i + 1 < bytes.length) {
          const b1 = bytes[i + 1];
          const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
          if ((b1 & 0xc0) !== 0x80 || cp < 0x80) {
            if (this.fatal) throw new TypeError("invalid utf-8");
            out += "\ufffd";
            i++;
          } else {
            out += String.fromCharCode(cp);
            i += 2;
          }
        } else if ((b0 & 0xf0) === 0xe0 && i + 2 < bytes.length) {
          const b1 = bytes[i + 1], b2 = bytes[i + 2];
          const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
          if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
            if (this.fatal) throw new TypeError("invalid utf-8");
            out += "\ufffd";
            i++;
          } else {
            out += String.fromCharCode(cp);
            i += 3;
          }
        } else if ((b0 & 0xf8) === 0xf0 && i + 3 < bytes.length) {
          const b1 = bytes[i + 1], b2 = bytes[i + 2], b3 = bytes[i + 3];
          const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
          if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80 || cp < 0x10000 || cp > 0x10ffff) {
            if (this.fatal) throw new TypeError("invalid utf-8");
            out += "\ufffd";
            i++;
          } else {
            const u = cp - 0x10000;
            out += String.fromCharCode(0xd800 + (u >> 10), 0xdc00 + (u & 0x3ff));
            i += 4;
          }
        } else {
          if (this.fatal) throw new TypeError("invalid utf-8");
          out += "\ufffd";
          i++;
        }
      }
      return out;
    }
  }

  function decodeParam(s) {
    try {
      return decodeURIComponent(s.replace(/\+/g, " "));
    } catch {
      return s;
    }
  }

  function encodeParam(s) {
    return encodeURIComponent(String(s))
      .replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase())
      .replace(/%20/g, "+");
  }

  class URLSearchParams {
    constructor(init = "") {
      this._entries = [];
      if (typeof init === "string") {
        const s = init.startsWith("?") ? init.slice(1) : init;
        if (s.length > 0) {
          for (const part of s.split("&")) {
            if (part.length === 0) continue;
            const eq = part.indexOf("=");
            if (eq >= 0) {
              this._entries.push([decodeParam(part.slice(0, eq)), decodeParam(part.slice(eq + 1))]);
            } else {
              this._entries.push([decodeParam(part), ""]);
            }
          }
        }
      } else if (init instanceof URLSearchParams) {
        for (const [k, v] of init._entries) this._entries.push([k, v]);
      } else if (Array.isArray(init)) {
        for (const pair of init) this._entries.push([String(pair[0]), String(pair[1])]);
      } else if (init && typeof init === "object") {
        for (const k of Object.keys(init)) this._entries.push([k, String(init[k])]);
      }
    }
    append(name, value) {
      this._entries.push([String(name), String(value)]);
    }
    delete(name) {
      const k = String(name);
      this._entries = this._entries.filter(([key]) => key !== k);
    }
    get(name) {
      const k = String(name);
      const found = this._entries.find(([key]) => key === k);
      return found ? found[1] : null;
    }
    getAll(name) {
      const k = String(name);
      return this._entries.filter(([key]) => key === k).map(([, v]) => v);
    }
    has(name) {
      const k = String(name);
      return this._entries.some(([key]) => key === k);
    }
    set(name, value) {
      const k = String(name), v = String(value);
      let set = false;
      const next = [];
      for (const pair of this._entries) {
        if (pair[0] === k) {
          if (!set) {
            next.push([k, v]);
            set = true;
          }
        } else {
          next.push(pair);
        }
      }
      if (!set) next.push([k, v]);
      this._entries = next;
    }
    keys() { return this._entries.map(([k]) => k)[Symbol.iterator](); }
    values() { return this._entries.map(([, v]) => v)[Symbol.iterator](); }
    entries() { return this._entries.map(([k, v]) => [k, v])[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
    forEach(cb, thisArg) {
      for (const [k, v] of this._entries) cb.call(thisArg, v, k, this);
    }
    toString() {
      return this._entries.map(([k, v]) => encodeParam(k) + "=" + encodeParam(v)).join("&");
    }
  }

  class URL {
    constructor(input) {
      const str = String(input);
      const m = /^(https?):\/\/([^/?#:]+|\[[^\]]+\])(?::(\d+))?([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(str);
      if (!m) throw new TypeError("Invalid URL: " + str);
      this.protocol = m[1].toLowerCase() + ":";
      this.hostname = m[2].toLowerCase();
      const rawPort = m[3] || "";
      const defaultPort = this.protocol === "https:" ? "443" : "80";
      this.port = rawPort === defaultPort ? "" : rawPort;
      this.pathname = m[4] || "/";
      this.searchParams = new URLSearchParams(m[5] || "");
      this.hash = m[6] || "";
    }
    get host() { return this.port ? this.hostname + ":" + this.port : this.hostname; }
    get origin() { return this.protocol + "//" + this.host; }
    get search() {
      const s = this.searchParams.toString();
      return s ? "?" + s : "";
    }
    set search(val) {
      this.searchParams = new URLSearchParams(String(val));
    }
    get href() { return this.origin + this.pathname + this.search + this.hash; }
    toString() { return this.href; }
  }

  global.btoa = btoa;
  global.atob = atob;
  global.TextEncoder = TextEncoder;
  global.TextDecoder = TextDecoder;
  global.URLSearchParams = URLSearchParams;
  global.URL = URL;

  const MAX_LOGS = 32;
  const MAX_LOG_CHARS = 8192;
  const logs = [];
  let logChars = 0;

  function appendLog(args) {
    if (logs.length >= MAX_LOGS || logChars >= MAX_LOG_CHARS) return;
    const parts = [];
    for (let i = 0; i < args.length; i++) {
      const v = args[i];
      if (typeof v === "string") parts.push(v);
      else if (v === null || v === undefined || typeof v !== "object") parts.push(String(v));
      else {
        try { parts.push(JSON.stringify(v)); } catch { parts.push(String(v)); }
      }
    }
    let line = parts.join(" ");
    const remaining = MAX_LOG_CHARS - logChars;
    if (line.length > remaining) line = line.slice(0, remaining);
    logs.push(line);
    logChars += line.length;
  }

  global.console = {
    log(...a) { appendLog(a); },
    info(...a) { appendLog(a); },
    warn(...a) { appendLog(a); },
    error(...a) { appendLog(a); },
    debug(...a) { appendLog(a); },
  };

  let doneCalled = false;
  let doneValue = undefined;

  global.$done = function (value) {
    if (doneCalled) return;
    doneCalled = true;
    doneValue = value;
  };

  function normalizeHeaders(obj) {
    if (obj === undefined || obj === null) return undefined;
    if (typeof obj !== "object" || Array.isArray(obj)) {
      throw new TypeError("headers must be an object");
    }
    const out = [];
    for (const key of Object.keys(obj)) {
      const val = obj[key];
      if (val === undefined || val === null) continue;
      if (Array.isArray(val)) {
        for (const item of val) out.push([String(key), String(item)]);
      } else {
        out.push([String(key), String(val)]);
      }
    }
    return out;
  }

  function parseStatus(raw) {
    if (raw === undefined || raw === null) return undefined;
    if (typeof raw === "number") {
      if (!Number.isInteger(raw) || raw < 100 || raw > 599) {
        throw new RangeError("invalid status code");
      }
      return raw;
    }
    if (typeof raw === "string") {
      const m = /^(?:HTTP\/\d(?:\.\d)?\s+)?(\d{3})(?:\s+.*)?$/i.exec(raw.trim());
      if (!m) throw new RangeError("invalid status string");
      return Number(m[1]);
    }
    throw new TypeError("invalid status type");
  }

  function extractBody(val) {
    if (val === undefined || val === null) return { kind: "none", data: null };
    if (typeof val === "string") return { kind: "text", data: val };
    if (val instanceof Uint8Array) return { kind: "bytes", data: val };
    if (ArrayBuffer.isView(val)) {
      return { kind: "bytes", data: new Uint8Array(val.buffer, val.byteOffset, val.byteLength) };
    }
    if (val instanceof ArrayBuffer) {
      return { kind: "bytes", data: new Uint8Array(val) };
    }
    throw new TypeError("body must be a string or Uint8Array");
  }

  global.__voleFinalize = function (isResponsePhase) {
    global.__voleResultBody = null;
    if (!doneCalled || doneValue === undefined || doneValue === null) {
      return JSON.stringify({ action: "pass", logs });
    }
    if (typeof doneValue !== "object" || Array.isArray(doneValue)) {
      throw new TypeError("$done expects an object");
    }
    if (doneValue.abort === true) {
      return JSON.stringify({ action: "abort", logs });
    }
    if (!isResponsePhase && doneValue.response && typeof doneValue.response === "object") {
      const r = doneValue.response;
      const status = parseStatus(r.status !== undefined ? r.status : r.statusCode);
      const headers = normalizeHeaders(r.headers);
      const body = extractBody(r.body);
      global.__voleResultBody = body.data;
      return JSON.stringify({
        action: "respond",
        status: status === undefined ? 200 : status,
        headers: headers === undefined ? [] : headers,
        bodyKind: body.kind,
        logs,
      });
    }
    const status = parseStatus(doneValue.status !== undefined ? doneValue.status : doneValue.statusCode);
    const headers = normalizeHeaders(doneValue.headers);
    const body = extractBody(doneValue.body);
    const url = doneValue.url === undefined ? undefined : String(doneValue.url);
    const method = doneValue.method === undefined ? undefined : String(doneValue.method);
    if (
      url === undefined &&
      method === undefined &&
      status === undefined &&
      headers === undefined &&
      body.kind === "none"
    ) {
      return JSON.stringify({ action: "pass", logs });
    }
    global.__voleResultBody = body.data;
    return JSON.stringify({
      action: "modify",
      url,
      method,
      status,
      headers,
      bodyKind: body.kind,
      logs,
    });
  };
})(globalThis);
