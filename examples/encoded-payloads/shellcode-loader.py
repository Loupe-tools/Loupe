# Loupe sample: the shape of a Python shellcode loader. Inert. The byte
# string only carries the markers analysts recognise (msfvenom-style
# prologue, register zeroing, PEB walk, NOP sled); the rest is filler and
# it is never executed.
import ctypes

buf = (
    b"\xfc\xe8\x82\x00\x00\x00\x60\x89\xe5\x31\xc0\x64\x8b\x50\x30\x8b\x52\x0c"
    b"\x8b\x52\x14\x90\x90\x90\x90\x90\x90\x90\x90\x41\x41\x41\x41\x41\x41\x41"
)

def run(shellcode):
    k32 = ctypes.windll.kernel32
    mem = k32.VirtualAlloc(None, len(shellcode), 0x3000, 0x40)
    ctypes.memmove(mem, shellcode, len(shellcode))
    k32.CreateThread(None, 0, mem, None, 0, None)

if __name__ == "__main__":
    print("sample only; not calling run()")
