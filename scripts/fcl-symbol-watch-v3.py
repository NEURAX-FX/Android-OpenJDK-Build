# FCL SymbolTable V3: run inside GDB, after attaching to your own FCL process.
# No DWARF required live; manifest is tied to the exact runtime binary.
import gdb
import os
import re
import json
import time
import struct
import hashlib
import shutil

inf = gdb.selected_inferior()
if not inf.pid:
    raise RuntimeError("Attach to FCL first")
pid = inf.pid
with open(os.environ["FCL_V3_MANIFEST"]) as f:
    manifest = json.load(f)
if manifest["abi"] != 3:
    raise RuntimeError("Incorrect V3 manifest")
limit = int(os.environ.get("FCL_V3_COUNT", "2"))
stride = int(os.environ.get("FCL_V3_STRIDE", "2048"))
filter_text = os.environ.get("FCL_V3_FILTER", "").encode("utf-8")
if not 1 <= limit <= 4 or stride < 1 or stride >= 2**64 or len(filter_text) > 127 or b"\0" in filter_text:
    raise RuntimeError("Invalid watch count, stride, or filter")

def maps():
    with open("/proc/%d/maps" % pid) as f:
        return f.read()

def entries(raw):
    for line in raw.splitlines():
        p = line.split(maxsplit=5)
        if len(p) >= 5:
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            yield lo, hi, p

initial_maps = maps()
candidates = [(lo, p) for lo, hi, p in entries(initial_maps)
              if len(p) == 6 and p[2] == "00000000"
              and p[5].endswith("/lib/server/libjvm.so")]
if len(candidates) != 1:
    raise RuntimeError("Expected exactly one JVM offset-zero mapping")
base, mapping = candidates[0]
lib = mapping[5]
if os.stat(lib).st_ino != int(mapping[4]):
    raise RuntimeError("Mapped JVM inode no longer matches on-disk binary")
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()
if sha256(lib) != manifest["sha256"]:
    raise RuntimeError("Wrong JRE/manifest pair; refusing to set breakpoints")
addr = {k: base + int(v, 16) for k, v in manifest["symbols"].items()}
for name, a in addr.items():
    if not any(lo <= a < hi and len(p) == 6 and p[5] == lib
               for lo, hi, p in entries(initial_maps)):
        # BSS can be anonymous; only code sites must map to the file.
        if name not in ("fcl_v3_slots", "fcl_v3_stride", "fcl_v3_filter"):
            raise RuntimeError("Invalid hook address: " + name)

journal = open("transactions.jsonl", "a", buffering=1)
snapshot = open("snapshot.txt", "a", buffering=1)
with open("maps.initial.txt", "w") as f:
    f.write(initial_maps)
shutil.copyfile(lib, "libjvm.so")
slots = [None] * limit
pending = {}
hooks = {}
event = None
generation = 0
core_saved = False

def tid():
    t = gdb.selected_thread()
    return t.ptid[1] or t.ptid[0] if t else 0
def reg(name):
    return int(gdb.parse_and_eval("$" + name)) & ((1 << 64)-1)
def read64(a):
    return struct.unpack("<Q", bytes(inf.read_memory(a, 8)))[0]
def write64(a, v):
    inf.write_memory(a, struct.pack("<Q", v))
def log(kind, **kw):
    d = dict(event=kind, time_ns=time.time_ns(), tid=tid())
    d.update(kw)
    journal.write(json.dumps(d, ensure_ascii=True) + "\n")
def cmd(s):
    try:
        return gdb.execute(s, to_string=True)
    except gdb.error as e:
        return "ERROR %s: %s\n" % (s, e)
def pc_info():
    pc = reg("pc")
    for lo, hi, p in entries(maps()):
        if lo <= pc < hi:
            return dict(pc=pc, mapping=" ".join(p),
                        file_offset=pc-lo+int(p[2],16),
                        jvm_image_offset=pc-base if len(p)==6 and p[5]==lib else None)
    return dict(pc=pc, mapping=None)
def suspicious(v):
    return v != 0 and (v & 0xffffffff) == 0
def find(slot):
    return next((i for i, s in enumerate(slots) if s and s["slot"] == slot), None)
def key(slot):
    return (tid(), slot)
def get_pending(slot):
    return [v for (t,a),v in pending.items() if a == slot]
def drop(i, reason):
    s = slots[i]
    if not s:
        return
    write64(addr["fcl_v3_slots"]+8*i, 0)
    s["bp"].delete()
    log("DISARM", slot=s["slot"], generation=s["gen"], reason=reason)
    for k in list(pending):
        if k[1] == s["slot"]:
            del pending[k]
    slots[i] = None

def capture(reason, slot, actual, expected=None, **extra):
    global core_saved
    log("CAPTURE", reason=reason, slot=slot, actual=actual, expected=expected,
        **pc_info(), **extra)
    journal.flush()
    os.fsync(journal.fileno())
    snapshot.write("\n=== %s slot=%#x actual=%#x expected=%s ===\n" %
                   (reason, slot, actual, hex(expected) if expected is not None else "unknown"))
    snapshot.write(str(pc_info())+"\n")
    for s in ("info registers", "x/20i $pc-32", "bt 32", "info threads"):
        snapshot.write("\n--- "+s+" ---\n"+cmd(s))
    if slot:
        snapshot.write(cmd("x/96bx %#x" % max(0,slot-32)))
    with open("maps.capture.txt","w") as f:
        f.write(maps())
    snapshot.flush()
    os.fsync(snapshot.fileno())
    free = shutil.disk_usage(".").free
    log("CORE_START", free_bytes=free)
    if free < 2*1024**3:
        log("CORE_SKIPPED", reason="less than 2 GiB free; snapshot retained")
        return True
    try:
        gdb.execute("generate-core-file fcl-crash.core.partial")
        os.replace("fcl-crash.core.partial", "fcl-crash.core")
        core_saved = True
        log("CORE_SAVED", size=os.stat("fcl-crash.core").st_size)
        gdb.write("CORE SAVED: "+os.path.abspath("fcl-crash.core")+"\n")
    except (gdb.error, OSError) as e:
        log("CORE_FAILED", error=str(e))
        gdb.write("CORE FAILED; partial file and logs retained: %s\n" % e)
    return True

def arm(slot, name):
    global generation
    if not slot or slot & 7 or find(slot) is not None:
        return False
    actual = read64(slot)
    if suspicious(actual):
        return capture("BAD_AT_CANDIDATE",slot,actual, symbol=name)
    i = next((i for i,s in enumerate(slots) if s is None), None)
    if i is None:
        eligible = [i for i,s in enumerate(slots) if not get_pending(s["slot"])]
        if not eligible:
            log("CANDIDATE_SKIPPED", slot=slot, symbol=name, reason="all slots have open transactions")
            return False
        i = min(eligible, key=lambda i: slots[i]["gen"])
        drop(i,"rotate")
    old_numbers = {b.number for b in (gdb.breakpoints() or [])}
    gdb.execute("watch -location *(unsigned long long*)%#x" % slot, to_string=True)
    new = [b for b in (gdb.breakpoints() or []) if b.number not in old_numbers]
    if len(new) != 1 or new[0].type != gdb.BP_HARDWARE_WATCHPOINT:
        for b in new:
            b.delete()
        raise RuntimeError("Hardware watchpoint unavailable; refusing software fallback")
    generation += 1
    slots[i] = dict(slot=slot, bp=new[0], gen=generation, last=actual, name=name)
    write64(addr["fcl_v3_slots"]+8*i,slot)
    log("ARM",slot=slot,generation=generation,actual=actual,symbol=name,
        breakpoint=new[0].number)
    return False

def hook(name):
    slot = reg("x0")
    if name == "fcl_v3_candidate":
        ptr, n = reg("x1"), min(reg("x2"), 512)
        label = bytes(inf.read_memory(ptr,n)).decode("utf-8","backslashreplace")
        return arm(slot,label)
    if name == "fcl_v3_suspect":
        return capture("V1_FALLBACK_READER_NOT_WRITER",slot,reg("x1"),
                       pending=get_pending(slot), operation_ptr=reg("x2"))
    i = find(slot)
    if i is None:
        return False
    s = slots[i]
    actual = read64(slot)
    if name == "fcl_v3_retire":
        log("RETIRE",slot=slot,generation=s["gen"],actual=actual)
        drop(i,"retire")
        return False
    expected = reg("x1")
    if name == "fcl_v3_before":
        if suspicious(actual):
            return capture("BAD_BEFORE_LEGAL_STORE",slot,actual,expected)
        pending[key(slot)] = dict(expected=expected,old=actual,generation=s["gen"])
        log("BEFORE",slot=slot,generation=s["gen"],old=actual,expected=expected,**pc_info())
    elif name == "fcl_v3_after":
        tx = pending.pop(key(slot),None)
        log("AFTER",slot=slot,generation=s["gen"],actual=actual,expected=expected,
            transaction=tx,consistent=(actual==expected),**pc_info())
        if suspicious(actual):
            return capture("BAD_AFTER_STORE",slot,actual,expected,transaction=tx)
        s["last"]=actual
    return False

def watched(s):
    slot = s["slot"]
    actual = read64(slot)
    tx = pending.get(key(slot))
    expected = tx["expected"] if tx else None
    # This is attribution evidence, not proof that every matching store is legal.
    consistent = tx is not None and actual == expected and tx["generation"] == s["gen"]
    info = pc_info()
    log("HW_WRITE",slot=slot,generation=s["gen"],old=s["last"],actual=actual,
        expected=expected,consistent=consistent,**info)
    old = s["last"]
    s["last"] = actual
    if suspicious(actual) or not consistent:
        return capture("HW_WRITE_SUSPECT" if suspicious(actual) else "HW_WRITE_UNANNOUNCED",
                       slot,actual,expected,old=old,transaction=tx,
                       symbol=s["name"])
    return False

def on_stop(e):
    global event
    event=e
def on_exit(e):
    global event
    event=e

gdb.events.stop.connect(on_stop)
gdb.events.exited.connect(on_exit)
try:
    gdb.execute("set can-use-hw-watchpoints 1")
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set print thread-events off")
    # JVM uses synchronous signals internally; V1 hook is the fallback.
    for sig in ("SIGSEGV","SIGBUS","SIGILL","SIGPIPE","SIGUSR1","SIGUSR2","SIGQUIT","SIGALRM"):
        gdb.execute("handle "+sig+" nostop noprint pass")
    gdb.execute("handle SIGABRT stop print pass")
    write64(addr["fcl_v3_stride"],0)
    inf.write_memory(addr["fcl_v3_slots"],b"\0"*32)
    inf.write_memory(addr["fcl_v3_filter"],filter_text+b"\0"*(128-len(filter_text)))
    for name in ("fcl_v3_candidate","fcl_v3_retire","fcl_v3_before","fcl_v3_after","fcl_v3_suspect"):
        b=gdb.Breakpoint("*%#x"%addr[name],internal=True)
        hooks[b.number]=(name,b)
        snapshot.write(name+" "+cmd("x/i %#x"%addr[name]))
    write64(addr["fcl_v3_stride"],stride)
    log("START",pid=pid,base=base,sha256=manifest["sha256"],stride=stride,
        count=limit,filter=filter_text.decode("utf-8"))
    gdb.write("V3 ARMED: %d hardware slots, sample stride %d\n"%(limit,stride))
    while inf.pid:
        event=None
        gdb.execute("continue",to_string=True)
        if isinstance(event,gdb.ExitedEvent) or not inf.pid:
            log("EXIT")
            break
        done=False
        if isinstance(event,gdb.BreakpointEvent):
            for b in event.breakpoints:
                if b.number in hooks:
                    done=hook(hooks[b.number][0])
                else:
                    s=next((s for s in slots if s and s["bp"].number==b.number),None)
                    if s:
                        done=watched(s)
                    else:
                        log("UNKNOWN_BREAKPOINT",number=b.number)
                        done=True
                if done:
                    break
        elif isinstance(event,gdb.SignalEvent):
            if event.stop_signal=="SIGABRT":
                done=capture("SIGABRT_FALLBACK",0,0)
            else:
                log("STOP_SIGNAL",signal=event.stop_signal)
                done=True
        else:
            log("UNKNOWN_STOP")
            done=True
        if done:
            break
finally:
    if inf.pid:
        try:
            write64(addr["fcl_v3_stride"],0)
            inf.write_memory(addr["fcl_v3_slots"],b"\0"*32)
        except (gdb.error, OSError) as e:
            log("DISABLE_FAILED",error=str(e))
        for s in slots:
            if s and s["bp"].is_valid():
                s["bp"].delete()
        for name,b in hooks.values():
            if b.is_valid():
                b.delete()
        gdb.execute("detach")
    gdb.events.stop.disconnect(on_stop)
    gdb.events.exited.disconnect(on_exit)
    journal.close()
    snapshot.close()
