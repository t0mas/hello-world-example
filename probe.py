#!/usr/bin/env python3
"""Runner hardening probe: kernel modules, sysctls, user namespace, AppArmor, seccomp, volume
ownership, memory and swap, as seen from a tenant container. Serves a text page on :8080."""
import http.server, os, socket, sys, time

def rd(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except Exception as e:
        return f"ERR {e.__class__.__name__}: {e}"

def modules():
    return sorted(l.split()[0] for l in rd("/proc/modules").splitlines() if l.strip() and not l.startswith("ERR"))

SOCKS = [  # (label, family, type, proto)
    ("sctp", socket.AF_INET, socket.SOCK_STREAM, 132),
    ("dccp", socket.AF_INET, 6, 33),
    ("tipc", 30, socket.SOCK_RDM, 0),
    ("rds", 21, socket.SOCK_SEQPACKET, 0),
    ("can", 29, socket.SOCK_RAW, 1),
    ("appletalk", 5, socket.SOCK_DGRAM, 0),
    ("ax25", 3, socket.SOCK_SEQPACKET, 0),
    ("x25", 9, socket.SOCK_SEQPACKET, 0),
    ("atm", 8, socket.SOCK_DGRAM, 0),
]

def sockets():
    out = []
    for label, fam, typ, proto in SOCKS:
        try:
            s = socket.socket(fam, typ, proto)
            s.close()
            out.append(f"{label}: OPENED")
        except OSError as e:
            out.append(f"{label}: refused errno={e.errno} {e.strerror}")
    return out

HELD = []
def alloc(mb):
    for _ in range(mb):
        b = bytearray(1024 * 1024)
        for i in range(0, len(b), 4096):
            b[i] = 1
        HELD.append(b)

def volume():
    d = os.environ.get("PROBE_VOLUME", "/data")
    if not os.path.isdir(d):
        return [f"{d}: no volume"]
    st = os.stat(d)
    out = [f"{d}: uid={st.st_uid} gid={st.st_gid} mode={oct(st.st_mode & 0o7777)}"]
    try:
        p = os.path.join(d, "probe-writes.log")
        with open(p, "a") as f:
            f.write(time.strftime("%FT%TZ", time.gmtime()) + "\n")
        out.append(f"write OK, {sum(1 for _ in open(p))} lines")
    except OSError as e:
        out.append(f"write FAILED errno={e.errno} {e.strerror}")
    return out

def timesync():
    """adjtimex(2) read-only (modes 0): the kernel's clock state as chronyd keeps it. TIME_OK (0)
    with STA_UNSYNC (0x40) clear means chronyd has a selected source; TIME_ERROR (5) or
    STA_UNSYNC set means it has none (a runner whose chrony.conf cloud-init replaced)."""
    import ctypes, ctypes.util
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
        buf = ctypes.create_string_buffer(512)  # struct timex, modes = 0 (read only)
        rc = libc.adjtimex(buf)
        status = int.from_bytes(buf.raw[40:44], "little", signed=True)
        maxerr = int.from_bytes(buf.raw[24:32], "little", signed=True)
        esterr = int.from_bytes(buf.raw[32:40], "little", signed=True)
        return (f"adjtimex rc={rc} ({'TIME_OK' if rc == 0 else 'TIME_ERROR' if rc == 5 else rc}) "
                f"status=0x{status:x} unsync={'yes' if status & 0x40 else 'no'} maxerror_us={maxerr} esterror_us={esterr}")
    except Exception as e:
        return f"adjtimex ERR {e}"

STATE = {"mods0": None, "socks": None, "mods1": None}

def snap():
    L = [f"time {time.strftime('%FT%TZ', time.gmtime())}", f"uname {os.uname().release}"]
    L.append("timesync " + timesync())
    L.append("== sysctl")
    for k in ["modules_disabled", "unprivileged_bpf_disabled", "kptr_restrict", "dmesg_restrict",
              "perf_event_paranoid", "unprivileged_userns_clone"]:
        L.append(f"kernel.{k} = {rd('/proc/sys/kernel/' + k)}")
    L.append("== identity")
    L.append("uid_map " + " ".join(rd("/proc/self/uid_map").split()))
    L.append("gid_map " + " ".join(rd("/proc/self/gid_map").split()))
    L.append("apparmor " + rd("/proc/self/attr/current"))
    for l in rd("/proc/self/status").splitlines():
        if l.split(":")[0] in ("Seccomp", "Seccomp_filters", "NoNewPrivs", "CapEff", "CapBnd"):
            L.append(l.replace("\t", " "))
    L.append("== volume")
    L += volume()
    L.append("== memory")
    for l in rd("/proc/meminfo").splitlines():
        if l.split(":")[0] in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            L.append(" ".join(l.split()))
    for f in ["memory.current", "memory.peak", "memory.max", "memory.swap.current", "memory.events"]:
        L.append(f"{f} " + " ".join(rd('/sys/fs/cgroup/' + f).split()))
    L.append(f"held_mb {len(HELD)}")
    L.append("== modules at start (%d)" % len(STATE["mods0"]))
    L.append(" ".join(STATE["mods0"]))
    if STATE["socks"] is not None:
        L.append("== socket families (PROBE_SOCKETS=1)")
        L += STATE["socks"]
        new = sorted(set(STATE["mods1"]) - set(STATE["mods0"]))
        L.append("modules loaded by the socket tests: " + (" ".join(new) or "none"))
    now = modules()
    L.append("== modules now (%d)" % len(now))
    L.append(" ".join(now))
    return "\n".join(L) + "\n"

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b"ok\n" if self.path == "/healthz" else snap().encode())
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    STATE["mods0"] = modules()
    if "--build" in sys.argv:
        print("PROBE-BUILD modules_disabled", rd("/proc/sys/kernel/modules_disabled"))
        print("PROBE-BUILD uid_map", " ".join(rd("/proc/self/uid_map").split()))
        print("PROBE-BUILD timesync", timesync())
        for s in sockets():
            print("PROBE-BUILD socket", s)
        print("PROBE-BUILD new modules", " ".join(sorted(set(modules()) - set(STATE["mods0"]))) or "none")
        sys.exit(0)
    if os.environ.get("PROBE_SOCKETS") == "1":
        STATE["socks"] = sockets()
        STATE["mods1"] = modules()
    mb = int(os.environ.get("ALLOC_MB", "0") or 0)
    if mb:
        alloc(mb)
    http.server.ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
