#!/usr/bin/env python3
"""Produce the exact-binary V3 hook manifest from its matching DWARF."""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

if len(sys.argv) != 5:
    raise SystemExit("Usage: fcl-v3-manifest.py LLVM_NM LIBJVM DEBUGINFO OUTPUT")
nm, binary, dbg, output = sys.argv[1:]
binary = Path(binary)
data = binary.read_bytes()
if data[:6] != b"\x7fELF\x02\x01":
    raise SystemExit("Expected little-endian ELF64")
eh = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
if eh[1] != 3 or eh[2] != 183:
    raise SystemExit("Expected AArch64 ET_DYN")
loads = [struct.unpack_from("<IIQQQQQQ",data,eh[5]+i*eh[9])
         for i in range(eh[10])]
loads = [p for p in loads if p[0] == 1]
if not any(p[2] == 0 and p[3] == 0 for p in loads):
    raise SystemExit("Unsupported ELF load bias: offset-zero LOAD must have vaddr zero")

names = {
    "fcl_v3_candidate", "fcl_v3_retire", "fcl_v3_before", "fcl_v3_after",
    "fcl_v3_suspect", "fcl_v3_stride", "fcl_v3_slots", "fcl_v3_filter",
}
values = {}
text = subprocess.check_output([nm,"--defined-only","--format=posix",dbg],text=True)
for line in text.splitlines():
    fields = line.split()
    if len(fields) >= 3 and fields[0] in names:
        name, typ, value = fields[:3]
        if name in values:
            raise SystemExit("Duplicate symbol: " + name)
        a = int(value,16)
        is_control = name in {"fcl_v3_stride","fcl_v3_slots","fcl_v3_filter"}
        size = {"fcl_v3_stride":8,"fcl_v3_slots":32,"fcl_v3_filter":128}.get(name,4)
        required_flag = 2 if is_control else 1
        if not any(p[1]&required_flag and p[3] <= a and a+size <= p[3]+p[6] for p in loads):
            raise SystemExit("Symbol outside expected LOAD: "+name)
        values[name] = hex(a)
if values.keys() != names:
    raise SystemExit("Missing V3 symbols: "+str(names-values.keys()))
if len(set(values.values())) != len(values):
    raise SystemExit("Hook/control addresses unexpectedly overlap")
Path(output).write_text(json.dumps(dict(abi=3,sha256=hashlib.sha256(data).hexdigest(),
                                        symbols=values),indent=2,sort_keys=True)+"\n")
print(Path(output).read_text())
