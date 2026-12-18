import ctypes, ctypes.wintypes as wt, sys, os

dbghelp = ctypes.WinDLL('dbghelp.dll', use_last_error=True)
k32 = ctypes.WinDLL('kernel32.dll', use_last_error=True)

hproc = k32.GetCurrentProcess()
symsrv = os.path.join(os.path.abspath('.'), 'symcache')
os.makedirs(symsrv, exist_ok=True)
sympath = symsrv
dbghelp.SymInitializeW.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.BOOL]
dbghelp.SymInitializeW.restype = wt.BOOL
if not dbghelp.SymInitializeW(hproc, sympath, False):
    print('SymInitialize failed', ctypes.get_last_error()); sys.exit(1)

dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR,
                                     ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
path = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else 'ntoskrnl_guest.exe')
base = dbghelp.SymLoadModuleExW(hproc, None, path, None, 0x140000000, 0, None, 0)
print('module base', hex(base), 'err', ctypes.get_last_error())
if not base:
    sys.exit(1)

# SYMBOL_INFOW
class SYMBOL_INFOW(ctypes.Structure):
    _fields_ = [('SizeOfStruct', wt.ULONG), ('TypeIndex', wt.ULONG), ('Reserved', ctypes.c_uint64 * 2),
                ('Index', wt.ULONG), ('Size', wt.ULONG), ('ModBase', ctypes.c_uint64),
                ('Flags', wt.ULONG), ('Value', ctypes.c_uint64), ('Address', ctypes.c_uint64),
                ('Register', wt.ULONG), ('Scope', wt.ULONG), ('Tag', wt.ULONG), ('NameLen', wt.ULONG),
                ('MaxNameLen', wt.ULONG), ('Name', wt.WCHAR * 1)]

ENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, ctypes.POINTER(SYMBOL_INFOW), wt.ULONG, ctypes.c_void_p)
dbghelp.SymEnumTypesW.argtypes = [wt.HANDLE, ctypes.c_uint64, ENUMPROC, ctypes.c_void_p]
dbghelp.SymEnumTypesW.restype = wt.BOOL

target = sys.argv[2] if len(sys.argv) > 2 else '_EPROCESS'
found = {}

def cb(psym, size, ctx):
    nm = ctypes.wstring_at(ctypes.addressof(psym.contents) + SYMBOL_INFOW.Name.offset, psym.contents.NameLen).rstrip('\x00')
    if target.lower() in nm.lower():
        found[nm] = psym.contents.TypeIndex
        print('found', nm, hex(psym.contents.TypeIndex))
    return True

p = ENUMPROC(cb)
if not dbghelp.SymEnumTypesW(hproc, base, p, None):
    print('SymEnumTypes failed', ctypes.get_last_error()); sys.exit(1)
print('total matches', len(found))
if target not in found:
    # exact match missing; exit
    sys.exit(0)

ti = found[target]
dbghelp.SymGetTypeInfo.argtypes = [wt.HANDLE, ctypes.c_uint64, ctypes.c_ulong, ctypes.c_int, ctypes.c_void_p]
dbghelp.SymGetTypeInfo.restype = wt.BOOL

def getinfo(typeid, kind, bufsize=8):
    buf = ctypes.create_string_buffer(bufsize)
    if not dbghelp.SymGetTypeInfo(hproc, base, typeid, kind, buf):
        return None
    return buf

tag = getinfo(ti, 0, 4)
print('tag', int.from_bytes(tag.raw[:4], 'little'))
length = getinfo(ti, 2, 8)
print('size', int.from_bytes(length.raw[:8], 'little'))
cnt = getinfo(ti, 13, 4)
n = int.from_bytes(cnt.raw[:4], 'little')
print('children', n)

buf = (ctypes.c_ubyte * (8 + 4 * n))()
ctypes.memmove(buf, (ctypes.c_ulong * 2)(n, 0), 8)
if not dbghelp.SymGetTypeInfo(hproc, base, ti, 7, buf):
    print('findchildren failed', ctypes.get_last_error()); sys.exit(1)
ids = (ctypes.c_ulong * n).from_buffer(buf, 8)

def getname(typeid):
    p = ctypes.c_void_p()
    if not dbghelp.SymGetTypeInfo(hproc, base, typeid, 1, ctypes.byref(p)):
        return None
    return ctypes.wstring_at(p.value) if p.value else None

for i in range(n):
    cid = ids[i]
    nm = getname(cid)
    offbuf = getinfo(cid, 10, 4)
    off = int.from_bytes(offbuf.raw[:4], 'little') if offbuf else None
    lenb = getinfo(cid, 2, 8)
    ln = int.from_bytes(lenb.raw[:8], 'little') if lenb else None
    bitb = getinfo(cid, 14, 4)
    bit = int.from_bytes(bitb.raw[:4], 'little') if bitb else None
    print('%4d %-40s off=%s bit=%s len=%s' % (i, nm, hex(off) if off is not None else None, bit, ln))
