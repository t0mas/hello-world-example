const http = require("http");

const port = Number(process.env.PORT || 8080);
const started = new Date().toISOString();

http
  .createServer((req, res) => {
    if (req.url === "/healthz") {
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end("ok\n");
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><title>Hello, world</title><h1>Hello, world</h1><p>Running since ${started}.</p>\n`);
  })
  .listen(port, "0.0.0.0", () => console.log(`listening on ${port}`));
