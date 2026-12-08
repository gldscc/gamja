// Runs before any other script. V8's heap limit does not cover array buffer backing stores, so
// every path that allocates one first asks the host for room. Native constructors never escape
// this closure, and no user code (getters, valueOf, species) may run between a successful
// `charge` and its allocation; otherwise nested calls could all pass before any of them allocates.
(function (reserve) {
  "use strict";
  const {apply, defineProperty, deleteProperty, getOwnPropertyDescriptor, getPrototypeOf,
    ownKeys, setPrototypeOf} = Reflect;
  const {trunc, min, max} = Math;
  const {asIntN} = BigInt;
  const NativeBuffer = ArrayBuffer;
  const TypeErr = TypeError;
  const RangeErr = RangeError;
  const {iterator, species, toStringTag} = Symbol;
  const bufferProto = NativeBuffer.prototype;
  const TypedArray = getPrototypeOf(Uint8Array);
  const typedProto = TypedArray.prototype;
  const getter = (proto, key) => {
    const {get} = getOwnPropertyDescriptor(proto, key);
    return value => apply(get, value, []);
  };
  const bufferLength = getter(bufferProto, "byteLength");
  const tagOf = getter(typedProto, toStringTag);
  const lengthOf = getter(typedProto, "length");
  const bytesOf = getter(typedProto, "byteLength");
  const offsetOf = getter(typedProto, "byteOffset");
  const bufferOf = getter(typedProto, "buffer");
  const {set: nativeSet, with: nativeWith, toReversed, toSorted} = typedProto;
  const {transfer, transferToFixedLength} = bufferProto;
  const kinds = {__proto__: null};

  function charge(bytes) {
    if (!reserve(bytes)) throw new RangeErr("Array buffer allocation exceeds the function memory limit");
  }
  function toIndex(value) {
    const index = trunc(+value) || 0;
    if (index < 0 || index > 9007199254740991) throw new RangeErr("Invalid array buffer length");
    return index;
  }
  function relative(value, length, fallback) {
    if (value === undefined) return fallback;
    const index = trunc(+value) || 0;
    return index < 0 ? max(length + index, 0) : min(index, length);
  }
  function isBuffer(value) {
    try { bufferLength(value); return true; } catch { return false; }
  }
  function kindOf(value) {
    const kind = kinds[tagOf(value)];
    if (!kind) throw new TypeErr("this is not a typed array");
    return kind;
  }
  // Read a subclass prototype before charging: the lookup can run user code.
  function subclass(target, wrapper) {
    const proto = target === wrapper ? null : target.prototype;
    return typeof proto === "object" ? proto : null;
  }
  function adopt(value, proto) {
    if (proto !== null) setPrototypeOf(value, proto);
    return value;
  }
  function hidden(object, key, value) {
    defineProperty(object, key, {value, writable: true, configurable: true, enumerable: false});
  }
  function methods(object, source) {
    for (const key of ownKeys(source)) hidden(object, key, source[key]);
  }
  function install(name, Native, wrapper, statics) {
    for (const key of statics) {
      const descriptor = getOwnPropertyDescriptor(Native, key);
      if (descriptor) defineProperty(wrapper, key, descriptor);
    }
    defineProperty(wrapper, "name", {value: name, configurable: true});
    defineProperty(wrapper, "prototype", {value: Native.prototype, writable: false});
    defineProperty(Native.prototype, "constructor", {value: wrapper});
    hidden(globalThis, name, wrapper);
  }

  function copyBytes(buffer, from, count) {
    charge(count);
    const copy = new NativeBuffer(count);
    const {Native} = kinds.Uint8Array;
    if (count > 0) apply(nativeSet, new Native(copy), [new Native(buffer, from, count)]);
    return copy;
  }

  function GuardedBuffer(length) {
    if (!new.target) throw new TypeErr("Constructor ArrayBuffer requires 'new'");
    const bytes = toIndex(length);
    const proto = subclass(new.target, GuardedBuffer);
    charge(bytes);
    return adopt(new NativeBuffer(bytes), proto);
  }
  // Resizable buffers are unsupported: the options argument is ignored, as before ES2024.
  const kept = ["constructor", "byteLength", "detached", toStringTag];
  for (const key of ownKeys(bufferProto)) {
    let keep = false;
    for (let i = 0; i < kept.length; i++) keep ||= kept[i] === key;
    if (!keep) deleteProperty(bufferProto, key);
  }
  const move = native => function (length) {
    const target = length === undefined ? bufferLength(this) : toIndex(length);
    if (target !== bufferLength(this)) charge(target);
    return apply(native, this, [target]);
  };
  methods(bufferProto, {
    slice(start, end) {
      const length = bufferLength(this);
      const from = relative(start, length, 0);
      const to = relative(end, length, length);
      return copyBytes(this, from, max(min(to, bufferLength(this)) - from, 0));
    },
    transfer: move(transfer),
    transferToFixedLength: move(transferToFixedLength),
  });
  install("ArrayBuffer", NativeBuffer, GuardedBuffer, ["isView", species]);

  function guardTyped(name, Native) {
    const size = Native.BYTES_PER_ELEMENT;
    const allocate = length => {
      charge(length * size);
      return new Native(length);
    };
    kinds[name] = {Native, size, allocate, big: name === "BigInt64Array" || name === "BigUint64Array"};

    function Guarded(source, offset, length) {
      if (!new.target) throw new TypeErr(`Constructor ${name} requires 'new'`);
      const proto = subclass(new.target, Guarded);
      if (source === null || (typeof source !== "object" && typeof source !== "function")) {
        return adopt(allocate(toIndex(source)), proto);
      }
      if (tagOf(source) !== undefined) {
        const count = lengthOf(source);
        charge(count * size);
        return adopt(new Native(source), proto);
      }
      if (isBuffer(source)) return adopt(new Native(source, offset, length), proto);
      // Read the size once and fill by index, so a patched iterator cannot change it later.
      const iterate = source[iterator];
      const list = iterate == null ? source : [...{__proto__: null, [iterator]: () => apply(iterate, source, [])}];
      const count = max(trunc(+list.length) || 0, 0);
      const target = allocate(count);
      for (let i = 0; i < count; i++) target[i] = list[i];
      return adopt(target, proto);
    }
    defineProperty(Guarded, "length", {value: 3, configurable: true});
    setPrototypeOf(Guarded, TypedArray);
    install(name, Native, Guarded, ["BYTES_PER_ELEMENT"]);

    const {fromBase64, fromHex} = Native;
    if (fromBase64) {
      methods(Guarded, {
        fromBase64(text, options) {
          let plain;
          if (options !== undefined) {
            const {alphabet, lastChunkHandling} = options;
            plain = {__proto__: null, alphabet, lastChunkHandling};
          }
          if (typeof text === "string") charge(text.length);
          return apply(fromBase64, Native, [text, plain]);
        },
        fromHex(text) {
          if (typeof text === "string") charge(text.length / 2);
          return apply(fromHex, Native, [text]);
        },
      });
    }
  }
  for (const name of ownKeys(globalThis)) {
    const {value} = getOwnPropertyDescriptor(globalThis, name);
    if (typeof value === "function" && getPrototypeOf(value) === TypedArray) guardTyped(name, value);
  }

  // These return the receiver's built-in type: species lookups would run user code mid-allocation.
  methods(typedProto, {
    slice(start, end) {
      const {Native, size, allocate} = kindOf(this);
      const length = lengthOf(this);
      const from = relative(start, length, 0);
      const to = relative(end, length, length);
      const count = max(min(to, lengthOf(this)) - from, 0);
      const copy = allocate(count);
      if (count > 0) apply(nativeSet, copy, [new Native(bufferOf(this), offsetOf(this) + from * size, count)]);
      return copy;
    },
    map(callback, thisArg) {
      const {allocate} = kindOf(this);
      if (typeof callback !== "function") throw new TypeErr("callback is not a function");
      const length = lengthOf(this);
      const result = allocate(length);
      for (let i = 0; i < length; i++) result[i] = apply(callback, thisArg, [this[i], i, this]);
      return result;
    },
    filter(callback, thisArg) {
      const {allocate} = kindOf(this);
      if (typeof callback !== "function") throw new TypeErr("callback is not a function");
      const length = lengthOf(this);
      const scratch = allocate(length);
      let count = 0;
      for (let i = 0; i < length; i++) {
        const value = this[i];
        if (apply(callback, thisArg, [value, i, this])) scratch[count++] = value;
      }
      const result = allocate(count);
      for (let i = 0; i < count; i++) result[i] = scratch[i];
      return result;
    },
    with(index, value) {
      const {big} = kindOf(this);
      const at = trunc(+index) || 0;
      const element = big ? asIntN(64, value) : +value;
      charge(bytesOf(this));
      return apply(nativeWith, this, [at, element]);
    },
    toReversed() {
      kindOf(this);
      charge(bytesOf(this));
      return apply(toReversed, this, []);
    },
    toSorted(compare) {
      kindOf(this);
      charge(bytesOf(this));
      return apply(toSorted, this, [compare]);
    },
  });

  // Both allocate shared memory outside any of the limits above.
  deleteProperty(globalThis, "WebAssembly");
  deleteProperty(globalThis, "SharedArrayBuffer");
})
