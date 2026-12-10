import { createHash } from "node:crypto";
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";

const ROOT = resolve(process.cwd());
const PORT = Number(process.env.PORT ?? 4174);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".hpk": "application/octet-stream",
};

function safeResolvePath(rawUrl) {
  const pathname = (rawUrl ?? "/").split("?")[0] ?? "/";
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return null;

  const rel = decoded === "/" ? "demo/index.html" : decoded.replace(/^\/+/, "");
  const full = resolve(ROOT, rel);
  if (full !== ROOT && !full.startsWith(ROOT + sep)) {
    return null;
  }
  return full;
}

const server = createServer((req, res) => {
  const fullPath = safeResolvePath(req.url);
  if (!fullPath || !existsSync(fullPath)) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
    return;
  }

  let st;
  try {
    st = statSync(fullPath);
  } catch {
    res.writeHead(404);
    res.end("Not Found");
    return;
  }
  if (!st.isFile()) {
    res.writeHead(404);
    res.end("Not Found");
    return;
  }

  const contentType = MIME_TYPES[extname(fullPath).toLowerCase()] ?? "application/octet-stream";
  const etag = `"${createHash("sha1").update(`${fullPath}:${st.size}:${st.mtimeMs}`).digest("hex").slice(0, 16)}"`;

  const ifMatch = req.headers["if-match"];
  if (typeof ifMatch === "string" && ifMatch !== etag) {
    res.writeHead(412, { ETag: etag });
    res.end();
    return;
  }

  const rangeHeader = req.headers.range;
  if (typeof rangeHeader === "string") {
    const m = /^bytes=(\d+)-(\d*)$/.exec(rangeHeader.trim());
    if (!m || !m[1]) {
      res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
      res.end();
      return;
    }
    const start = Number(m[1]);
    const end = m[2] ? Math.min(st.size - 1, Number(m[2])) : st.size - 1;
    if (start >= st.size || end < start) {
      res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
      res.end();
      return;
    }
    res.writeHead(206, {
      "Content-Type": contentType,
      "Content-Length": String(end - start + 1),
      "Content-Range": `bytes ${start}-${end}/${st.size}`,
      "Accept-Ranges": "bytes",
      ETag: etag,
    });
    createReadStream(fullPath, { start, end }).pipe(res);
    return;
  }

  res.writeHead(200, {
    "Content-Type": contentType,
    "Content-Length": String(st.size),
    "Accept-Ranges": "bytes",
    ETag: etag,
  });
  createReadStream(fullPath).pipe(res);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`@kviria/hexpack demo running at http://127.0.0.1:${PORT}/`);
});
