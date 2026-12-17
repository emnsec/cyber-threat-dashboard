"""Tiny SMTP sink for tests: accepts mail and saves each message as an .eml file.

    python tests/smtp_sink.py OUT_DIR [--port 2525] [--starttls CERT KEY]

With --starttls the server offers STARTTLS (using the given certificate) and
refuses mail until the client has upgraded. Python 3.11+, standard library only.
Test use only - it accepts any sender and recipient.
"""
import argparse
import asyncio
import pathlib
import ssl
import time


class Session:
    def __init__(self, reader, writer, out_dir, tls_ctx):
        self.r, self.w, self.out, self.ctx = reader, writer, out_dir, tls_ctx
        self.tls = False
        self.reset()

    def reset(self):
        self.mail_from, self.rcpts = None, []

    async def send(self, line):
        self.w.write((line + "\r\n").encode())
        await self.w.drain()

    async def run(self):
        await self.send("220 smtp-sink ready")
        while True:
            raw = await self.r.readline()
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            cmd = line[:4].upper()
            if cmd in ("EHLO", "HELO"):
                lines = ["250-smtp-sink", "250-8BITMIME", "250-SIZE 52428800"]
                if self.ctx and not self.tls:
                    lines.append("250-STARTTLS")
                lines.append("250 OK")
                for l in lines:
                    await self.send(l)
            elif line.upper() == "STARTTLS" and self.ctx and not self.tls:
                await self.send("220 Ready to start TLS")
                await self.w.start_tls(self.ctx)
                self.tls = True
                self.reset()
            elif cmd == "MAIL":
                if self.ctx and not self.tls:
                    await self.send("530 Must issue a STARTTLS command first")
                    continue
                self.mail_from = line[10:].strip()
                await self.send("250 OK")
            elif cmd == "RCPT":
                self.rcpts.append(line[8:].strip().strip("<>"))
                await self.send("250 OK")
            elif cmd == "DATA":
                await self.send("354 End data with <CR><LF>.<CR><LF>")
                body = bytearray()
                while True:
                    chunk = await self.r.readline()
                    if chunk in (b".\r\n", b".\n") or not chunk:
                        break
                    if chunk.startswith(b".."):
                        chunk = chunk[1:]
                    body += chunk
                name = self.out / f"{time.time():.6f}.eml"
                name.write_bytes(b"X-Envelope-To: " + ",".join(self.rcpts).encode() + b"\r\n" + bytes(body))
                self.reset()
                await self.send("250 OK: queued")
            elif cmd == "RSET":
                self.reset()
                await self.send("250 OK")
            elif cmd == "NOOP":
                await self.send("250 OK")
            elif cmd == "QUIT":
                await self.send("221 Bye")
                self.w.close()
                return
            else:
                await self.send("502 Command not implemented")


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2525)
    ap.add_argument("--starttls", nargs=2, metavar=("CERT", "KEY"))
    a = ap.parse_args()
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    ctx = None
    if a.starttls:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(*a.starttls)

    async def handle(reader, writer):
        try:
            await Session(reader, writer, out, ctx).run()
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
            pass

    server = await asyncio.start_server(handle, a.host, a.port)
    print(f"smtp sink listening on {a.host}:{a.port} (starttls={'on' if ctx else 'off'})", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
