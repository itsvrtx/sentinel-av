// Sentinel AV - Structural & Behavioral Anti-Evasion YARA-X Rules
// Targets invariant loader stubs, API hashing, direct syscalls, and packing markers
// rather than fragile file hashes.

rule Evasion_API_Hashing_Traversal {
    meta:
        description = "Detects PEB InMemoryOrderModuleList traversal combined with ROR13/DJB2 API hashing"
        threat_level = "High"
        category = "Anti-Evasion / Shellcode"
    strings:
        // x64 GS:[60h] PEB access + Ldr/InMemoryOrderModuleList offsets
        $peb64_a = { 65 48 8B ?? 60 00 00 00 }
        $peb64_b = { 65 48 A1 60 00 00 00 00 00 00 00 }
        // x86 FS:[30h] PEB access
        $peb32 = { 64 A1 30 00 00 00 }
        // ROR13 hashing instruction (ror r32, 0x0d)
        $ror13_a = { C1 C? 0D }
        $ror13_b = { C1 ?? 0D }
        // DJB2 hash multiplier (imul reg, 0x21 or shl 5 + add)
        $djb2_a = { 6B ?? 21 }
        $djb2_b = { C1 E? 05 }
    condition:
        ($peb64_a or $peb64_b or $peb32) and ($ror13_a or $ror13_b or ($djb2_a and $djb2_b))
}

rule Evasion_Direct_Syscall_Stub {
    meta:
        description = "Detects Hell's Gate / Halo's Gate / SysWhispers direct syscall stub sequences"
        threat_level = "Critical"
        category = "Anti-Evasion / Direct Syscall"
    strings:
        // x64 syscall stub: mov r10, rcx; mov eax, <imm32>; syscall; ret
        $stub_x64 = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
        // Indirect syscall jump pattern: mov r10, rcx; mov eax, <imm32>; jmp r11 / jmp [mem]
        $indirect_x64 = { 4C 8B D1 B8 ?? ?? 00 00 49 FF E3 }
        $indirect_mem = { 4C 8B D1 B8 ?? ?? 00 00 FF 25 }
        // Framework artifact strings (only in combination with syscall bytes)
        $s_halo = "HalosGate" ascii wide nocase
        $s_hell = "HellsGate" ascii wide nocase
        $s_sysw = "SW2_SYSCALL" ascii wide
    condition:
        #stub_x64 >= 2 or
        (#stub_x64 >= 1 and ($s_halo or $s_hell or $s_sysw)) or
        ($indirect_x64 and ($s_halo or $s_hell or $s_sysw)) or
        ($indirect_mem and ($s_halo or $s_hell or $s_sysw))
}

rule Evasion_Decryption_Stub_Loop {
    meta:
        description = "Detects tight XOR/ROL/ADD in-memory decryption stub loops over payload buffers"
        threat_level = "High"
        category = "Anti-Evasion / Crypter"
    strings:
        // xor byte ptr [reg + reg], al/dl/cl ; inc ; loop/jne
        $xor_loop1 = { 30 ?? ?? 48 FF C? 48 39 ?? 75 }
        $xor_loop2 = { 80 34 ?? ?? 48 FF C? E2 }
        // xor + rol/ror multi-op stub
        $rol_xor = { 32 ?? C0 C? ?? 88 ?? 48 FF C? }
        // Sentinel / offensive loader memory alloc + decrypt indicator
        $mem_alloc1 = "VirtualAlloc" ascii
        $mem_alloc2 = "VirtualProtect" ascii
        $mem_alloc3 = "NtAllocateVirtualMemory" ascii
    condition:
        (any of ($xor_loop*, $rol_xor)) and any of ($mem_alloc*)
}

rule Evasion_Reflective_Loader_Beacon {
    meta:
        description = "Detects reflective DLL loader and C2 beacon staging signatures in memory or unpacked payloads"
        threat_level = "Critical"
        category = "In-Memory Loader"
    strings:
        // "ReflectiveLoader" & beacon markers encoded as hex so rule text never self-matches
        $ref1 = { 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 }
        $ref2 = { 5F 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 40 }
        $beacon1 = { 62 65 61 63 6F 6E 2E 64 6C 6C }
        $beacon2 = { 62 65 61 63 6F 6E 2E 78 36 34 2E 64 6C 6C }
        $sliver = { 73 6C 69 76 65 72 70 62 }
        $sleepmask = { 53 6C 65 65 70 4D 61 73 6B }
    condition:
        any of ($ref*) or any of ($beacon*) or ($sliver and $sleepmask)
}
