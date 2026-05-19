import os, sys, ctypes, subprocess, time

DLL_PATH = "delta_force.dll"
DRIVER_NAME = "DeltaForceDrv"
REG_KEY = f"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{DRIVER_NAME}"

def install_driver():
    cmd = f'sc create "{DRIVER_NAME}" binPath= "C:\\Windows\\System32\\drivers\\{DRIVER_NAME}.sys" start= demand'
    subprocess.run(cmd, shell=True)
    time.sleep(1)
    ctypes.windll.kernel32.LoadLibraryA(f"C:\\Windows\\System32\\drivers\\{DRIVER_NAME}.sys")

def find_process(name):
    for proc in os.popen("tasklist /FI \"IMAGENAME eq " + name + "\"").read().splitlines()[1:]:
        pid = int(proc.split()[-1]) if proc else 0
        return pid
    return 0

def inject(pid):
    kernel32 = ctypes.windll.kernel32
    h_proc = kernel32.OpenProcess(0x1F0FFF, False, pid)
    dll_path_bytes = DLL_PATH.encode('utf-8') + b'\x00'
    load_lib = kernel32.GetProcAddress(kernel32.GetModuleHandleA("kernel32.dll"), "LoadLibraryA")
    addr = kernel32.VirtualAllocEx(h_proc, None, len(dll_path_bytes), 0x1000 | 0x2000, 4)
    kernel32.WriteProcessMemory(h_proc, addr, dll_path_bytes, len(dll_path_bytes), None)
    kernel32.CreateRemoteThread(h_proc, None, 0, load_lib, addr, 0, None)
    kernel32.CloseHandle(h_proc)

if __name__ == "__main__":
    pid = find_process("DeltaForce.exe")
    if not pid: print("[!] Game not running"); sys.exit(1)
    
    install_driver()
    inject(pid)
    print(f"[+] Injected into PID {pid}")
