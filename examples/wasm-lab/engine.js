// Runs scopedrift_lab.wasm: one fresh instance per comparison, talking over a
// minimal in-memory WASI (stdin, stdout, stderr, nothing else). The module gets
// no clock, randomness, files, environment or network.

const SUCCESS = 0;
const ERRNO_BADF = 8;
const ERRNO_NOSYS = 52;

class Exit extends Error {
  constructor(code) {
    super(`module exited with status ${code}`);
    this.code = code;
  }
}

function streams(input) {
  const output = { 1: [], 2: [] };
  let offset = 0;
  let memory;
  const view = () => new DataView(memory.buffer);
  const buffers = (ptr, count) =>
    Array.from({ length: count }, (_, i) => {
      const at = view().getUint32(ptr + i * 8, true);
      return new Uint8Array(memory.buffer, at, view().getUint32(ptr + i * 8 + 4, true));
    });

  const implemented = {
    fd_read(fd, iovs, count, nread) {
      if (fd !== 0) return ERRNO_BADF;
      let total = 0;
      for (const target of buffers(iovs, count)) {
        const part = input.subarray(offset, offset + target.length);
        target.set(part);
        offset += part.length;
        total += part.length;
      }
      view().setUint32(nread, total, true);
      return SUCCESS;
    },
    fd_write(fd, iovs, count, nwritten) {
      if (!(fd in output)) return ERRNO_BADF;
      let total = 0;
      for (const source of buffers(iovs, count)) {
        output[fd].push(source.slice());
        total += source.length;
      }
      view().setUint32(nwritten, total, true);
      return SUCCESS;
    },
    environ_sizes_get(count, size) {
      view().setUint32(count, 0, true);
      view().setUint32(size, 0, true);
      return SUCCESS;
    },
    environ_get: () => SUCCESS,
    proc_exit(code) {
      throw new Exit(code);
    },
  };

  return {
    implemented,
    attach(exported) {
      memory = exported;
    },
    text(fd) {
      const decoder = new TextDecoder();
      return output[fd].map((part) => decoder.decode(part, { stream: true })).join("") + decoder.decode();
    },
  };
}

/** Compiles the module and returns `compare({ before, after, failOn })`. */
export async function loadEngine(bytes) {
  const module = await WebAssembly.compile(bytes);
  return async function compare({ before, after, failOn = "widening" }) {
    const request = JSON.stringify({ before, after, fail_on: failOn });
    const io = streams(new TextEncoder().encode(request));
    const imports = {};
    for (const { module: namespace, name } of WebAssembly.Module.imports(module)) {
      imports[namespace] ??= {};
      imports[namespace][name] = io.implemented[name] ?? (() => ERRNO_NOSYS);
    }
    const { exports } = await WebAssembly.instantiate(module, imports);
    io.attach(exports.memory);
    try {
      exports._start();
    } catch (error) {
      if (!(error instanceof Exit) || error.code !== 0) {
        throw new Error(`${error.message}\n${io.text(2)}`.trim(), { cause: error });
      }
    }
    const response = JSON.parse(io.text(1));
    return {
      exitCode: response.exit_code,
      error: response.error,
      human: response.human,
      report: response.report ? JSON.parse(response.report) : null,
      evidence: response.evidence,
    };
  };
}
