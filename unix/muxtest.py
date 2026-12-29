#!/usr/bin/env python3
"""qtb.SocksMux and the control port against the real other side.

  muxtest.py QTB_SOCKS [MUXD [TEST...]]

QTB_SOCKS is qtb's client (what runs next to the browser), MUXD the server
of this repository on a mock Tor network whose exits open real connections
(_build/default/unix/regress/muxd.exe). Bytes go

  this script -> unix socket -> qtb-socks -> frames -> muxd: Mux, Socks,
  Term, Tor.Client, Circuit -> mock relays -> TCP -> this script

and are compared by SHA-256.
"""
import asyncio, hashlib, os, random, re, socket, stat, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPLY_OK = b"\5\0\0\1" + bytes(6)


def stream(seed, total):
    r = random.Random(seed)
    while total > 0:
        n = min(total, r.randrange(1, 70000))
        yield r.randbytes(n)
        total -= n


def digest(seed, total):
    h = hashlib.sha256()
    for b in stream(seed, total):
        h.update(b)
    return h.hexdigest()


async def server(reader, writer):
    """SOURCE seed n: n bytes, then the end; SINK n: the digest of n bytes; HOLD: silence"""
    try:
        words = (await reader.readline()).decode().split()
        if words[0] == "SOURCE":
            for b in stream(int(words[1]), int(words[2])):
                writer.write(b)
                await writer.drain()
        elif words[0] == "SINK":
            h, left = hashlib.sha256(), int(words[1])
            while left:
                b = await reader.read(min(left, 65536))
                if not b:
                    break
                h.update(b)
                left -= len(b)
            writer.write(h.hexdigest().encode() + b"\n")
            await writer.drain()
        elif words[0] == "HOLD":
            await reader.read()
            Test.held_ended += 1
        writer.close()
    except (ConnectionError, IndexError, asyncio.CancelledError):
        writer.close()


class Test:
    held_ended = 0

    def __init__(self, qtb_socks, muxd, tmp):
        self.bin, self.muxd, self.dir = qtb_socks, muxd, tmp
        self.sock = os.path.join(tmp, "s.sock")
        self.muxds = []

    async def start(self):
        self.srv = await asyncio.start_server(server, "127.0.0.1", 0)
        port = self.srv.sockets[0].getsockname()[1]
        # what stands in for qrexec: qtb-socks starts "call", which reaches
        # the service, started here (qtb-socks's children may not use the network)
        call = os.path.join(self.dir, "call")
        with open(call, "w") as f:
            f.write(f'#!/bin/sh\nexec socat -b 262144 FD:0 UNIX-CONNECT:"{self.dir}/qrexec"\n')
        os.chmod(call, stat.S_IRWXU)
        qrexec = socket.socket(socket.AF_UNIX)
        qrexec.bind(self.dir + "/qrexec")
        qrexec.listen()

        def serve():
            while True:
                try:
                    c, _ = qrexec.accept()
                except OSError:
                    return
                with c, open(self.dir + "/muxd.log", "a") as log:
                    self.muxds.append(subprocess.Popen([self.muxd, f"127.0.0.1:{port}"], stdin=c, stdout=c, stderr=log))
        threading.Thread(target=serve, daemon=True).start()
        open(self.dir + "/gate", "w").close()
        self.proc = subprocess.Popen(
            [self.bin, "-m", "mux", "-v", "-q", call, "-g", self.dir + "/gate", "-l", self.sock],
            stderr=open(self.dir + "/socks.log", "w"))
        for _ in range(200):
            if os.path.exists(self.sock):
                break
            await asyncio.sleep(0.02)

    async def connect(self, site="site", cmd=None, host=b"www.example.com"):
        for _ in range(100):  # the first ones may come before the call stands
            r, w = await asyncio.open_unix_connection(self.sock)
            user = site.encode()
            w.write(b"\5\1\2" + b"\1" + bytes([len(user)]) + user + b"\5nonce")
            w.write(b"\5\1\0\3" + bytes([len(host)]) + host + struct.pack(">H", 443))
            try:
                got = await asyncio.wait_for(r.readexactly(14), 10)
            except asyncio.IncompleteReadError:
                await asyncio.sleep(0.05)
                continue
            assert got == b"\5\2\1\0" + REPLY_OK, got
            if cmd:
                w.write(cmd.encode() + b"\n")
            return r, w
        raise RuntimeError("no connection")

    async def source(self, seed, total, site="site"):
        r, w = await self.connect(site, f"SOURCE {seed} {total}")
        h = hashlib.sha256()
        while b := await r.read(65536):
            h.update(b)
        w.close()
        return h.hexdigest() == digest(seed, total)

    async def sink(self, seed, total, site="site"):
        r, w = await self.connect(site, f"SINK {total}")
        for b in stream(seed, total):
            w.write(b)
            await w.drain()
        ok = (await r.readline()).decode().strip() == digest(seed, total)
        w.close()
        return ok

    def rss(self):
        status = open(f"/proc/{self.muxds[-1].pid}/status").read()
        return int(re.search(r"VmHWM:\s+(\d+)", status)[1]) // 1024

    # ---- the tests ----

    async def t_first(self):
        t = time.monotonic()
        return await self.source(1, 5000), f"{(time.monotonic() - t) * 1000:.0f} ms with the call"

    async def t_large(self):
        t, n = time.monotonic(), 30 << 20
        down = await self.source(2, n)
        d = time.monotonic() - t
        t, m = time.monotonic(), 8 << 20
        up = await self.sink(3, m)
        u = time.monotonic() - t
        return down and up, f"{n >> 20} MB down at {(n >> 20) / d:.0f} MB/s, {m >> 20} MB up at {(m >> 20) / u:.0f} MB/s"

    async def t_parallel(self):
        rng = random.Random(4)
        jobs = [(self.source if i % 3 else self.sink)(100 + i, rng.randrange(1, 600000), f"site{i % 12}") for i in range(60)]
        ok = await asyncio.gather(*jobs)
        return all(ok), f"{sum(ok)} of {len(ok)} transfers over 12 circuits"

    async def t_many(self):
        idle = [await self.connect(f"site{i % 8}", "HOLD") for i in range(200)]
        ok = await self.source(5, 100000)
        for _, w in idle:
            w.close()
        for _ in range(100):
            if Test.held_ended == 200:
                break
            await asyncio.sleep(0.05)
        return ok and Test.held_ended == 200, f"200 idle connections, one more transfers; closed ones that reached the server: {Test.held_ended}"

    async def t_paused(self):
        """readers that stop do not hold up the others, and go on later"""
        paused = [await self.connect("site", f"SOURCE {200 + i} 3000000") for i in range(3)]
        await asyncio.sleep(0.5)
        t = time.monotonic()
        other = await self.source(6, 1000000, "site2")
        d = time.monotonic() - t

        async def rest(i, r, w):
            h = hashlib.sha256()
            while b := await r.read(65536):
                h.update(b)
            w.close()
            return h.hexdigest() == digest(200 + i, 3000000)
        late = await asyncio.gather(*(rest(i, r, w) for i, (r, w) in enumerate(paused)))
        return other and all(late), f"1 MB beside three paused downloads: {d:.2f} s; those afterwards: {late}"

    async def t_aborts(self):
        for i in range(60):
            r, w = await self.connect(f"site{i % 4}", f"SOURCE {i} 2000000")
            await r.read(1000)
            w.transport.abort()
        return await self.source(7, 200000), "60 downloads cut off, the next one is whole"

    async def t_refused(self):
        bad = []
        for host in (b"127.0.0.1", b"router.local", b"x.onion"):
            r, w = await asyncio.open_unix_connection(self.sock)
            w.write(b"\5\1\0" + b"\5\1\0\3" + bytes([len(host)]) + host + b"\0\x50")
            if (await r.read(100)) != b"\5\0" + b"\5\1\0\1" + bytes(6) or await r.read(1):
                bad.append(host)
            w.close()
        return not bad, "local and onion names: a SOCKS failure, then the end"

    async def t_control(self):
        r, w = await asyncio.open_unix_connection(self.sock)
        w.write(b"AUTHENTICATE\r\nSETEVENTS CIRC STREAM\r\n")
        ok = [await r.readline(), await r.readline()] == [b"250 OK\r\n"] * 2
        ev = asyncio.create_task(self.source(8, 1000, "news.example"))
        seen = b""
        while b"CLOSED " not in seen:
            seen += await asyncio.wait_for(r.readline(), 10)
        await ev
        m = re.search(rb'650 CIRC (\w+) BUILT \$0{40}~guard,\$\w{40}~\w+,\$\w{40}~\w+ .*?'
                      rb'650 STREAM \w+ SENTCONNECT (\w+) www.example.com:443 SOCKS_USERNAME="news.example" SOCKS_PASSWORD="nonce"', seen, re.S)
        w.write(b"SIGNAL NEWNYM\r\nQUIT\r\n")
        rest = b""
        while b := await asyncio.wait_for(r.read(1000), 10):
            rest += b
        w.close()
        return ok and m and m[1] == m[2] and b"250 closing connection" in rest, "on the same socket: events name circuit and site"


async def main():
    qtb_socks = os.path.abspath(sys.argv[1])
    muxd = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else HERE + "/../_build/default/unix/regress/muxd.exe")
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        t = Test(qtb_socks, muxd, tmp)
        await t.start()
        try:
            for name in sys.argv[3:] or ["first", "large", "parallel", "many", "paused", "aborts", "refused", "control"]:
                try:
                    ok, what = await asyncio.wait_for(getattr(t, "t_" + name)(), 30)
                except Exception as e:
                    ok, what = False, repr(e)
                failed += not ok
                print("PASS" if ok else "FAIL", name + ":", what, flush=True)
            log = open(tmp + "/socks.log").read()
            print(f"{len(t.muxds)} call(s); memory of the server at most {t.rss()} MB")
            print(open(tmp + "/muxd.log").read()[-2000:], end="")
            if failed:
                print(log[-1500:])
        finally:
            t.proc.terminate()
            t.proc.wait()
    sys.exit(bool(failed))


asyncio.run(main())
