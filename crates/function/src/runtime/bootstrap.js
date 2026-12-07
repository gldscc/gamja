(function (native, config) {
  "use strict";
  const {parse, stringify} = JSON;
  const {freeze, create, hasOwn, entries, fromEntries} = Object;
  const NativeFunction = Function;
  const Bytes = Uint8Array;
  const isView = ArrayBuffer.isView;
  const stringifyValue = value => typeof value === "string" ? value : stringify(value) ?? String(value);
  const modules = new Map();

  function load(target, parent) {
    const [filename, source] = native.resolve(target, parent);
    if (modules.has(filename)) return modules.get(filename).exports;
    const module = {exports: {}};
    modules.set(filename, module);
    try {
      const evaluate = new NativeFunction("exports", "module", "require", "__filename", "__dirname",
        source.replace(/^#![^\r\n]*/, ""));
      const require = specifier => load(specifier, filename);
      evaluate.call(module.exports, module.exports, module, require, filename,
        filename.slice(0, Math.max(0, filename.lastIndexOf("/"))));
    } catch (error) {
      modules.delete(filename);
      throw error;
    }
    return module.exports;
  }

  const console = fromEntries(["log", "info", "warn", "error", "debug"].map(level => [
    level, (...args) => {
      let line = "";
      for (const arg of args) {
        if (line.length >= 65536) break;
        let formatted;
        try { formatted = stringifyValue(arg); } catch { formatted = "[unserializable]"; }
        line += (line ? " " : "") + formatted.slice(0, 65536 - line.length);
      }
      native.log(line.slice(0, 65536));
    },
  ]));

  class TextEncoder {
    get encoding() { return "utf-8"; }
    encode(value = "") { return native.encode(String(value)); }
    encodeInto(value, destination) {
      if (!(destination instanceof Bytes)) throw new TypeError("Expected Uint8Array");
      let read = 0;
      let written = 0;
      for (const ch of String(value)) {
        const bytes = native.encode(ch);
        if (bytes.length > destination.length - written) break;
        destination.set(bytes, written);
        written += bytes.length;
        read += ch.length;
      }
      return {read, written};
    }
  }

  function bytesOf(value) {
    if (isView(value)) return new Bytes(value.buffer, value.byteOffset, value.byteLength);
    if (value instanceof ArrayBuffer) return new Bytes(value);
    throw new TypeError("Expected an ArrayBuffer or ArrayBuffer view");
  }

  class TextDecoder {
    constructor(label = "utf-8", options = {}) {
      if (!/^(?:utf-?8|unicode-1-1-utf-8)$/i.test(String(label).trim())) {
        throw new RangeError("Only UTF-8 is supported");
      }
      this.encoding = "utf-8";
      this.fatal = Boolean(options.fatal);
      this.ignoreBOM = Boolean(options.ignoreBOM);
    }
    decode(input = new Bytes()) { return native.decode(bytesOf(input), this.fatal, this.ignoreBOM); }
  }

  function atob(value) {
    const input = String(value).replace(/[\t\n\f\r ]/g, "");
    if (!/^[A-Za-z0-9+/]*(?:={0,2})$/.test(input)
        || input.length % 4 === 1 || (input.endsWith("=") && input.length % 4 !== 0)) {
      throw new TypeError("Invalid base64 input");
    }
    const bytes = Bytes.fromBase64(input);
    let result = "";
    for (let i = 0; i < bytes.length; i += 8192) {
      result += String.fromCharCode(...bytes.subarray(i, i + 8192));
    }
    return result;
  }

  function btoa(value) {
    const text = String(value);
    const bytes = new Bytes(text.length);
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code > 255) throw new TypeError("Expected a Latin-1 string");
      bytes[i] = code;
    }
    return bytes.toBase64();
  }

  const parseForm = input => parse(native.form(input.startsWith("?") ? input.slice(1) : input, false));
  let replaceSearchParams;

  class URLSearchParams {
    #pairs;
    #update;
    static {
      replaceSearchParams = (params, search) => { params.#pairs = parseForm(search); };
    }
    constructor(input = "", update) {
      if (typeof input === "string") {
        this.#pairs = parseForm(input);
      } else if (input?.[Symbol.iterator]) {
        this.#pairs = Array.from(input, entry => {
          const pair = Array.from(entry, String);
          if (pair.length !== 2) throw new TypeError("Expected a name and value");
          return pair;
        });
      } else {
        this.#pairs = entries(input ?? {}).map(([name, value]) => [name, String(value)]);
      }
      this.#update = update;
    }
    get size() { return this.#pairs.length; }
    append(name, value) { this.#pairs.push([String(name), String(value)]); this.#update?.(this); }
    delete(name, value) {
      name = String(name);
      if (value !== undefined) value = String(value);
      this.#pairs = this.#pairs.filter(([n, v]) => n !== name || (value !== undefined && v !== value));
      this.#update?.(this);
    }
    get(name) { return this.getAll(name)[0] ?? null; }
    getAll(name) {
      name = String(name);
      return this.#pairs.filter(([n]) => n === name).map(([, value]) => value);
    }
    has(name, value) {
      const values = this.getAll(name);
      return value === undefined ? values.length > 0 : values.includes(String(value));
    }
    set(name, value) {
      name = String(name);
      value = String(value);
      const first = this.#pairs.findIndex(([n]) => n === name);
      if (first === -1) this.#pairs.push([name, value]);
      else this.#pairs = this.#pairs.filter(([n], index) => n !== name || index === first);
      if (first !== -1) this.#pairs[first][1] = value;
      this.#update?.(this);
    }
    sort() {
      this.#pairs.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
      this.#update?.(this);
    }
    *entries() { for (const pair of this.#pairs) yield [...pair]; }
    *keys() { for (const [name] of this.#pairs) yield name; }
    *values() { for (const [, value] of this.#pairs) yield value; }
    [Symbol.iterator]() { return this.entries(); }
    forEach(callback, thisArg) {
      for (const [name, value] of this) callback.call(thisArg, value, name, this);
    }
    toString() { return native.form(stringify(this.#pairs), true); }
  }

  class URL {
    #parts;
    #params;
    constructor(input, base) {
      this.#parts = parse(native.url(String(input), base === undefined ? undefined : String(base)));
      this.#params = new URLSearchParams(this.search, params => this.#set("search", String(params), true));
    }
    #set(property, value, fromParams = false) {
      const next = parse(native.url(String(value), this.href, property));
      if (!fromParams && next.search !== this.search) replaceSearchParams(this.#params, next.search);
      this.#parts = next;
    }
    static canParse(input, base) { return URL.parse(input, base) !== null; }
    static parse(input, base) {
      try { return new URL(input, base); } catch { return null; }
    }
    get href() { return this.#parts.href; }
    set href(value) { this.#set("href", value); }
    get origin() { return this.#parts.origin; }
    get protocol() { return this.#parts.protocol; }
    set protocol(value) { this.#set("protocol", value); }
    get username() { return this.#parts.username; }
    set username(value) { this.#set("username", value); }
    get password() { return this.#parts.password; }
    set password(value) { this.#set("password", value); }
    get host() { return this.#parts.host; }
    set host(value) { this.#set("host", value); }
    get hostname() { return this.#parts.hostname; }
    set hostname(value) { this.#set("hostname", value); }
    get port() { return this.#parts.port; }
    set port(value) { this.#set("port", value); }
    get pathname() { return this.#parts.pathname; }
    set pathname(value) { this.#set("pathname", value); }
    get search() { return this.#parts.search; }
    set search(value) { this.#set("search", value); }
    get searchParams() { return this.#params; }
    get hash() { return this.#parts.hash; }
    set hash(value) { this.#set("hash", value); }
    toString() { return this.href; }
    toJSON() { return this.href; }
  }

  function request(input, init) {
    const method = String(init?.method ?? "GET");
    const headers = init?.headers ?? {};
    const pairs = headers[Symbol.iterator] ? Array.from(headers) : entries(headers);
    let body;
    if (init?.body != null) {
      const value = init.body;
      body = isView(value) || value instanceof ArrayBuffer ? bytesOf(value) : native.encode(String(value));
    }
    return [String(input), method, stringify(pairs.map(([k, v]) => [String(k), String(v)])), body];
  }

  function response([status, statusText, rawHeaders, body]) {
    const headers = new Map();
    for (const [name, value] of parse(rawHeaders)) {
      headers.set(name, headers.has(name) ? headers.get(name) + ", " + value : value);
    }
    const headerView = freeze({
      get: name => headers.get(String(name).toLowerCase()) ?? null,
      has: name => headers.has(String(name).toLowerCase()),
      entries: () => headers.entries(),
      keys: () => headers.keys(),
      values: () => headers.values(),
      [Symbol.iterator]: () => headers.entries(),
    });
    let used = false;
    function consume() {
      if (used) throw new TypeError("Response body already consumed");
      used = true;
      return body;
    }
    return {
      ok: status >= 200 && status < 300, status, statusText, headers: headerView,
      get bodyUsed() { return used; },
      async text() { return native.decode(consume(), false, false); },
      async json() { return parse(native.decode(consume(), false, false)); },
      async arrayBuffer() { return consume().buffer; },
    };
  }

  const env = freeze(Object.assign(create(null), config.env));
  Object.assign(globalThis, {
    console: freeze(console), process: freeze({env}),
    atob, btoa, TextEncoder, TextDecoder, URL, URLSearchParams,
    fetch: async (input, init) => {
      if (!config.egressEnabled) throw new Error("External egress is disabled");
      return response(native.external(...request(input, init)));
    },
    gamja: freeze({
      fetchInternal: async (service, path, init) => response(native.internal(...request(path, init), service)),
    }),
  });
  const context = {...config.context, getRemainingTimeInMillis: native.remaining};

  return async function (event) {
    const root = load(config.module, "");
    let handler = root;
    for (const key of config.export.split(".")) {
      handler = handler != null && hasOwn(handler, key) ? handler[key] : undefined;
    }
    if (typeof handler !== "function" && typeof root === "function") handler = root;
    if (typeof handler !== "function") throw new Error("Handler export is missing or is not a function");
    return stringify(await handler(event, context)) ?? "null";
  };
})
