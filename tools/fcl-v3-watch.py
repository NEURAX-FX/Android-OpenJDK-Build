# Run inside GDB after attach. ARM64 Android, all-stop mode.
# Only watched slots are logged; a fallback reader stop is not writer evidence.
import gdb
import os
import time
import json
import struct
import hashlib
import shutil
import collections

OUT = os.environ["FCL_V3_OUT"]
MANIFEST = os.environ["FCL_V3_MANIFEST"]
LIMIT = int(os.environ.get("FCL_V3_WATCHES", "2"))
STRIDE = int(os.environ.get("FCL_V3_STRIDE", "2048"))
FILTER = os.environ.get("FCL_V3_FILTER", "").encode("utf-8")
if not 1 <= LIMIT <= 4 or not 1 <= STRIDE < 2**64 or len(FILTER) > 127:
    raise ValueError("watches 1..4, stride >=1, filter <=127 UTF-8 bytes")
inf = gdb.selected_inferior()
pid = inf.pid
if not pid:
    raise RuntimeError("Attach to the JVM process first")
os.makedirs(OUT, exist_ok=True)
os.umask(0o077)
log = open(os.path.join(OUT, "events.jsonl"), "a", buffering=1)
active = collections.OrderedDict()
hooks = {}
pending = {}
seq = 0
current_event = None
exited = False
core_saved = False
armed = False
addr = {}
keep = []
try:
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set can-use-hw-watchpoints 1")
    gdb.execute("set non-stop off")
except gdb.error as e:
    raise RuntimeError("Cannot configure all-stop hardware watchpoints: " + str(e))
# HotSpot uses recoverable faults and signals. Do not swallow them.
for sig in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGPIPE", "SIGUSR1",
            "SIGUSR2", "SIGQUIT", "SIGCHLD", "SIGALRM"):
    try:
        gdb.execute("handle %s nostop noprint pass" % sig, to_string=True)
    except gdb.error:
        pass

def event(kind, **data):
    global seq
    seq += 1
    t = gdb.selected_thread()
    record = dict(seq=seq, time_ns=time.time_ns(), event=kind,
                  tid=t.ptid[1] if t else None, thread=t.name if t else None)
    record.update(data)
    log.write(json.dumps(record, ensure_ascii=True) + "\n")
    return record

def mem(a, n):
    return bytes(inf.read_memory(a, n))

def u64(a):
    return struct.unpack("<Q", mem(a, 8))[0]

def put(a, b):
    inf.write_memory(a, b)

def reg(n):
    return int(gdb.parse_and_eval("$" + n)) & ((1 << 64) - 1)

def cmd(s):
    try:
        return gdb.execute(s, to_string=True)
    except gdb.error as e:
        return "ERROR: " + str(e)

def maps():
    with open("/proc/%d/maps" % pid) as f:
        return f.read()

def map_at(a, m):
    for line in m.splitlines():
        try:
            lo, hi = (int(x,16) for x in line.split()[0].split("-"))
            if lo <= a < hi:
                return line
        except (ValueError, IndexError):
            pass
    return None

def sha(path):
    h = hashlib.sha256()
    with open(path,"rb") as f:
        for b in iter(lambda:f.read(1024*1024), b""):
            h.update(b)
    return h.hexdigest()

# Determine ELF load bias from PT_LOAD and mapping offsets, not from the
# executable mapping start. The Android linker can use unequal p_vaddr/p_offset.
def load_bias(path, map_text, image_path):
    with open(path,"rb") as f:
        eh = f.read(64)
        if eh[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H",eh,18)[0] != 183:
            raise RuntimeError("Expected little-endian AArch64 ELF64")
        phoff = struct.unpack_from("<Q",eh,32)[0]
        entsize, num = struct.unpack_from("<HH",eh,54)
        f.seek(phoff)
        ph = [f.read(entsize) for _ in range(num)]
    page = os.sysconf("SC_PAGE_SIZE")
    biases = set()
    for line in map_text.splitlines():
        fields = line.split(None,5)
        if len(fields) != 6 or fields[5] != image_path or "x" not in fields[1]:
            continue
        start = int(fields[0].split("-")[0],16)
        off = int(fields[2],16)
        for p in ph:
            typ, flags, po, va, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ",p)
            if typ == 1 and flags & 1 and po//page*page <= off < (po+fs+page-1)//page*page:
                biases.add(start - (va//page*page + off - po//page*page))
    if len(biases) != 1:
        raise RuntimeError("Cannot uniquely identify JVM load bias: %r" % biases)
    return biases.pop()

m = maps()
paths = {l.split(None,5)[5] for l in m.splitlines()
         if len(l.split(None,5)) == 6 and l.split(None,5)[5].endswith("/libjvm.so")}
if len(paths) != 1:
    raise RuntimeError("Expected one libjvm.so mapping, found %r" % paths)
image = paths.pop()
image_file = "/proc/%d/root%s" % (pid,image)
with open(MANIFEST) as f:
    manifest = json.load(f)
digest = sha(image_file)
if digest != manifest["sha256"]:
    raise RuntimeError("JVM binary SHA256 differs from manifest; refusing to arm")
bias = load_bias(image_file,m,image)
names = ("stride","slots","filter","candidate","retire","before","after","suspect")
addr = {n:bias+int(manifest["symbols"]["fcl_v3_"+n],16) for n in names}
if len(set(addr.values())) != len(addr):
    raise RuntimeError("Hook/control addresses collide")
for n in names:
    mapping = map_at(addr[n],m)
    if not mapping or image not in mapping:
        raise RuntimeError("Invalid hook/control mapping: "+n)
    perm = mapping.split()[1]
    if ("w" if n in ("stride","slots","filter") else "x") not in perm:
        raise RuntimeError("Wrong mapping permission for "+n)
shutil.copyfile(image_file,os.path.join(OUT,"libjvm.so"))
with open(os.path.join(OUT,"initial.maps"),"w") as f:
    f.write(m)
with open(os.path.join(OUT,"manifest.json"),"w") as f:
    json.dump(manifest,f,indent=2)
event("ATTACH",pid=pid,libjvm=image,sha256=digest,bias=hex(bias),
      stride=STRIDE,watches=LIMIT,filter=FILTER.decode("utf-8"))
print("V3 verified JVM SHA256; bias=%#x; output=%s" % (bias,OUT))

def sync_slots():
    slots = list(active)
    put(addr["slots"],struct.pack("<4Q",*(slots+[0]*(4-len(slots)))))

def suspect(v):
    return v != 0 and (v & 0xffffffff) == 0

def remove(slot, why):
    r = active.pop(slot,None)
    if r:
        r["bp"].delete()
        pending.pop(slot,None)
        sync_slots()
        event("DISARM",slot=hex(slot),reason=why,last=hex(r["last"]))

def snapshot(reason, slot, target, writer=False):
    global core_saved
    event("CAPTURE",reason=reason,slot=hex(slot),target=hex(target),
          writer_observed=writer,pc=hex(reg("pc")))
    with open(os.path.join(OUT,"snapshot.txt"),"w") as f:
        for c in ("info threads","bt 40","info registers","x/20i $pc-24",
                  "info symbol $pc","info proc mappings","info sharedlibrary"):
            f.write("\n===== "+c+" =====\n"+cmd(c)+"\n")
        try:
            f.write("\n===== slot neighborhood =====\n"+cmd("x/128bx %#x" % (slot-32)))
        except Exception:
            pass
        f.write("\n===== ALL THREADS =====\n"+cmd("thread apply all bt 12"))
    with open(os.path.join(OUT,"crash.maps"),"w") as f:
        f.write(maps())
    log.flush()
    os.fsync(log.fileno())
    free=shutil.disk_usage(OUT).free
    print("CAPTURE %s; free %.2f GiB; generating core while inferior is stopped" %
          (reason,free/2**30))
    partial=os.path.join(OUT,"fcl-crash.core.partial")
    final=os.path.join(OUT,"fcl-crash.core")
    try:
        if free < 2**30:
            raise RuntimeError("Less than 1 GiB free; not attempting core")
        # Honor Linux dump filter and VM_DONTDUMP as in the earlier capture.
        gdb.execute("generate-core-file "+partial)
        if os.path.getsize(partial) == 0:
            raise RuntimeError("empty core")
        os.replace(partial,final)
        core_saved=True
        event("CORE_SAVED",path=final,logical_bytes=os.path.getsize(final))
        print("CORE SAVED: "+final)
    except Exception as e:
        event("CORE_FAILED",error=str(e))
        print("CORE FAILED: "+str(e))
    log.flush()
    return True

def candidate(slot,p,n):
    if slot in active:
        return False
    if slot == 0 or slot & 7:
        event("INVALID_CANDIDATE",slot=hex(slot))
        return False
    name=mem(p,min(n,512)).decode("utf-8","backslashreplace")
    val=u64(slot)
    if suspect(val):
        return snapshot("already-corrupt-at-arm",slot,val)
    # A candidate is not published yet. Rotate the oldest idle watched node.
    if len(active) >= LIMIT:
        choices=[s for s in active if not pending.get(s)]
        if not choices:
            event("CANDIDATE_SKIPPED",slot=hex(slot),reason="all transactions pending")
            return False
        remove(choices[0],"rotation")
    bp=gdb.Breakpoint("*(unsigned long long*)%#x"%slot,
                      type=gdb.BP_WATCHPOINT,wp_class=gdb.WP_WRITE,
                      internal=False)
    if bp.type != gdb.BP_HARDWARE_WATCHPOINT:
        bp.delete()
        raise RuntimeError("Hardware watchpoint unavailable; refusing software fallback")
    bp.silent=True
    active[slot]=dict(bp=bp,last=val,name=name)
    sync_slots()
    event("ARM",slot=hex(slot),value=hex(val),symbol=name,bp=bp.number)
    return False

def tid():
    return gdb.selected_thread().ptid[1]

def watch_hit(slot):
    r=active[slot]
    old=r["last"]
    new=u64(slot)
    pc=reg("pc")
    transaction=pending.get(slot,{}).get(tid())
    authorized=transaction is not None and transaction["expected"]==new
    # AArch64 stop PC may be the store or the following instruction.
    # Save both candidates rather than guessing the instruction.
    event("HW_WRITE",slot=hex(slot),old=hex(old),new=hex(new),
          authorized=authorized,symbol=r["name"],pc=hex(pc),
          mapping=map_at(pc,maps()),registers=cmd("info registers"),
          instructions=cmd("x/12i $pc-16"),stack=cmd("bt 20"))
    r["last"]=new
    if suspect(new) or not authorized:
        return snapshot("suspect-hardware-write" if suspect(new) else
                        "unmatched-hardware-write",slot,new,True)
    return False

def hook_hit(name):
    slot=reg("x0")
    if name=="candidate":
        return candidate(slot,reg("x1"),reg("x2"))
    if name=="suspect":
        return snapshot("fallback-V1-reader-or-writer-check",slot,reg("x1"))
    if slot not in active:
        return False
    if name=="retire":
        event("RETIRE",slot=hex(slot),value=hex(u64(slot)))
        remove(slot,"before-free")
    elif name=="before":
        expected=reg("x1")
        old=u64(slot)
        pending.setdefault(slot,{})[tid()]=dict(expected=expected,old=old)
        event("BEFORE",slot=hex(slot),old=hex(old),expected=hex(expected),pc=hex(reg("pc")))
        if suspect(old):
            return snapshot("corrupt-before-legitimate-write",slot,old)
    elif name=="after":
        expected=reg("x1")
        actual=u64(slot)
        pending.get(slot,{}).pop(tid(),None)
        event("AFTER",slot=hex(slot),expected=hex(expected),actual=hex(actual))
        active[slot]["last"]=actual
        if suspect(actual):
            return snapshot("corrupt-after-legitimate-write",slot,actual)
    return False

def stopped(e):
    global current_event
    current_event=e

def on_exit(e):
    global exited
    exited=True

gdb.events.stop.connect(stopped)
gdb.events.exited.connect(on_exit)
try:
    for n in ("candidate","retire","before","after","suspect"):
        bp=gdb.Breakpoint("*%#x"%addr[n],internal=True)
        bp.silent=True
        hooks[bp.number]=n
        keep.append(bp)
    # Control variables written only when the inferior is stopped.
    put(addr["stride"],struct.pack("<Q",0))
    put(addr["slots"],b"\0"*32)
    put(addr["filter"],FILTER.ljust(128,b"\0"))
    put(addr["stride"],struct.pack("<Q",STRIDE))
    armed=True
    print("ARMED: sampled Symbol nodes, hardware-only watchpoints; waiting for write or fallback")
    while not exited and inf.is_valid() and inf.pid:
        current_event=None
        gdb.execute("continue")
        if exited or not inf.pid:
            break
        e=current_event
        if isinstance(e,gdb.BreakpointEvent):
            done=False
            # Watchpoint events take precedence over instrumentation.
            for b in e.breakpoints:
                slot=next((s for s,r in active.items() if r["bp"].number==b.number),None)
                if slot is not None:
                    done=watch_hit(slot)
                    if done: break
            if not done:
                for b in e.breakpoints:
                    if b.number in hooks:
                        done=hook_hit(hooks[b.number])
                        if done: break
            if done: break
        elif isinstance(e,gdb.SignalEvent):
            event("SIGNAL_STOP",signal=e.stop_signal)
            print("Unexpected signal stop: "+e.stop_signal)
            break
        else:
            event("UNEXPECTED_STOP")
            break
except BaseException as e:
    event("DEBUGGER_ERROR",error=repr(e))
    print("V3 DEBUGGER ERROR: "+repr(e))
    raise
finally:
    if inf.is_valid() and inf.pid:
        if armed:
            try:
                put(addr["stride"],struct.pack("<Q",0))
                put(addr["slots"],b"\0"*32)
            except gdb.error:
                pass
        for r in list(active.values()):
            if r["bp"].is_valid(): r["bp"].delete()
        for b in keep:
            if b.is_valid(): b.delete()
        # Do not kill or repair the process. Resume normal JVM error handling.
        try:
            gdb.execute("detach")
        except gdb.error:
            pass
    gdb.events.stop.disconnect(stopped)
    gdb.events.exited.disconnect(on_exit)
    log.close()
    print("V3 finished; core_saved=%s; log=%s"%(core_saved,OUT))
