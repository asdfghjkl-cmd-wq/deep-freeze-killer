"""Deep Freeze 8.63 password record codec (reconstructed from DeepFrz.sys).

Record array: config_blob + 0x27D (area size 0xC95)
  record i (0..19), stride 0x92, base = config_blob + 0x27D
    +0x12D (record +0x00)  dword id/flags
    +0x139 (record +0x0C)  dword keystream seed
    +0x13D (record +0x10)  encoded value: u16 len(=2+2*strlen), then
                           2 bytes per char, low byte = char ^ keystream, high byte 0
Keystream: state = seed; step: state = ((state//0xB1)*2 + (state%0xB1)*0x7F55) & 0xFFFF;
           key byte = state & 0xFF.
"""
import struct, sys

def step(s: int) -> int:
    return (((s // 0xB1) * 2 + (s % 0xB1) * 0x7F55) & 0xFFFF)

def decode_password(seed: int, rec_data: bytes) -> str:
    n = struct.unpack_from('<H', rec_data, 0)[0]
    if n < 2 or n % 2:
        raise ValueError('bad length word: %r' % n)
    L = (n - 2) // 2
    s = seed & 0xFFFFFFFF   # first step consumes the full 32-bit seed
    out = bytearray()
    for i in range(L):
        s = step(s)
        out.append(rec_data[2 + 2 * i] ^ (s & 0xFF))
    return out.decode('latin1')

def encode_password(seed: int, text: str) -> bytes:
    b = text.encode('latin1')
    out = bytearray(2 + 2 * len(b))
    struct.pack_into('<H', out, 0, 2 + 2 * len(b))
    s = seed & 0xFFFFFFFF   # first step consumes the full 32-bit seed
    for i, c in enumerate(b):
        s = step(s)
        out[2 + 2 * i] = c ^ (s & 0xFF)
    return bytes(out)

def dump_records(blob: bytes, base: int = 0x3AA, count: int = 20):
    if len(blob) < base + 0x12D + count * 0x92:
        count = max(0, (len(blob) - base - 0x12D) // 0x92)
    for i in range(count):
        r = base + i * 0x92
        rid = struct.unpack_from('<I', blob, r + 0x00)[0]
        seed = struct.unpack_from('<I', blob, r + 0x0C)[0]
        data = blob[r + 0x10: r + 0x10 + 0x82]
        try:
            pw = decode_password(seed, data)
        except Exception as e:
            pw = '<bad: %s>' % e
        print(i, 'id=%08X' % rid, 'seed=%08X' % seed, 'pw=%r' % pw)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('usage: pwrec.py <config_blob.bin>')
        sys.exit(1)
    blob = open(sys.argv[1], 'rb').read()
    dump_records(blob)
