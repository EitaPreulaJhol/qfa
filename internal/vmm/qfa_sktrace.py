# qfa secure call tracer, loaded into gdb by sk_trace.
#
# A hardware breakpoint on nt!VslpEnterIumSecureMode (VTL0) counts the
# secure calls NT makes into the Secure Kernel: the secure service call
# number (SSCN) is its second parameter (rdx), the caller is the return
# address at [rsp]. stop() returns False, so the guest never stops for gdb
# and gdb never reports a stop.
import json

import gdb

_tracer = None


class _QfaSKTrace(gdb.Breakpoint):
    def __init__(self, addr, max_hits):
        super().__init__("*" + hex(addr), type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
        self.max_hits = max_hits
        self.hits = 0
        self.calls = {}  # sscn -> {"count": n, "callers": {ret: n}, "args": [first r8 values]}

    def stop(self):
        try:
            frame = gdb.selected_frame()
            sscn = int(frame.read_register("rdx")) & 0xFFFFFFFF
            rsp = int(frame.read_register("rsp"))
            mem = gdb.selected_inferior().read_memory(rsp, 8)
            ret = int.from_bytes(bytes(mem), "little")
        except gdb.error:
            return False
        self.hits += 1
        c = self.calls.setdefault(sscn, {"count": 0, "callers": {}})
        c["count"] += 1
        c["callers"][ret] = c["callers"].get(ret, 0) + 1
        if self.hits >= self.max_hits:
            self.enabled = False
        return False


def qfa_sktrace_start(addr, max_hits):
    global _tracer
    if _tracer is not None:
        _tracer.delete()
    _tracer = _QfaSKTrace(addr, max_hits)
    print("qfa-sktrace: armed")


def qfa_sktrace_dump():
    t = _tracer
    out = {"hits": 0, "calls": {}, "limit_reached": False}
    if t is not None:
        out = {
            "hits": t.hits,
            "limit_reached": not t.enabled,
            "calls": {str(k): {"count": v["count"], "callers": {hex(r): n for r, n in v["callers"].items()}} for k, v in t.calls.items()},
        }
        t.delete()
    print("qfa-sktrace:" + json.dumps(out))
