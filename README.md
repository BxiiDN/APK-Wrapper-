# APK-Wrapper

Launcher game Android ARM64 yang menjalankan **EXE Windows asli milik Anda** lewat
runtime kompatibilitas buatan sendiri: PE loader, guest memory, translasi CPU
x86/x64 → ARM64, ABI bridge, dan Win32 shim. Ini bukan native port per game,
dan tidak memakai Wine, Box64, FEX, Winlator, mesin virtual, atau streaming.

Target referensi: Xiaomi Pad 6 (Snapdragon 870, Adreno 650, RAM 8 GB).

> **Status jujur:** ini masih tahap awal pengembangan runtime. Program konsol
> Windows buatan sendiri (x86 dan x64) sudah berjalan dan hasilnya terverifikasi.
> **Belum ada game PC yang bisa dimainkan**: bridge Direct3D, audio, input, dan
> translator AOT ARM64 belum dibangun. Lihat tabel di bawah.

## Status per komponen

| Komponen | Status | Bukti |
|---|---|---|
| PE loader (PE32/PE32+, relokasi, import, API set, delay import, TLS + callback, export/forwarder) | Berjalan | `pe_parse_fixtures`, `pe_rejects_malformed`, fixture `tlscb` |
| Guest memory (halaman 4 KiB, proteksi software, aman untuk host 16 KiB) | Berjalan | `guest_memory_protection` |
| Interpreter x86/x64 referensi (integer, string op, LOCK atomik, SSE/SSE2, x87) | Berjalan | `cpu_differential_vs_native`: 789 kasus × 300 input acak, identik bit-per-bit dengan CPU x86-64 asli |
| Win32 shim: kernel32 (~150 fungsi), msvcrt (~120), user32/winmm minimal | Sebagian | fixture `win32api`, `files`, `hello` |
| VFS (`C:\Game` read-only + overlay copy-on-write, profil per game untuk save) | Berjalan | fixture `files`, `win32api` |
| Translator AOT x86 → ARM64 + cache | **Belum dibangun** | — |
| JIT | **Belum dibangun** (fallback saat ini = interpreter) | — |
| Direct3D 9/10/11 → Vulkan/GLES | **Belum dibangun** | — |
| Turnip / pemilihan driver | Probe driver sistem saja; Turnip belum dibundel | layar "Device" |
| Audio (DirectSound/XAudio2 → AAudio) | **Belum dibangun** | — |
| Input (touch overlay, gamepad, XInput/DirectInput) | **Belum dibangun** | — |
| SEH / exception C++ | **Belum dibangun** (game berhenti dengan laporan) | — |
| Thread (CreateThread) | **Belum dibangun** (game berhenti dengan laporan) | — |
| Launcher Android (impor folder via SAF, pilih EXE, audit, setelan, log, hapus data) | Dibangun di CI | artifact APK |
| Uji di Xiaomi Pad 6 | **UNTESTED** | — |

Fixture `hello`, `compute`, dan `files` dibandingkan dengan program C yang sama
yang dikompilasi native (x86 lewat build i386 x87). Output dan exit code-nya identik.

### Batasan yang diketahui dan dilaporkan
- x87 memakai penyimpanan double (presisi 53-bit, default Windows). Hasil yang
  jatuh ke rentang subnormal double bisa beda 1 ulp. Tes menghitung kasus ini terpisah.
- Flag status pengecualian MXCSR (bit 0–5) belum dilacak.
- `RCPPS`/`RSQRTPS` mengembalikan nilai yang dibulatkan dengan benar, bukan
  aproksimasi 12-bit milik x86 (masih dalam batas error arsitektural).

## Aturan runtime
- Fungsi Win32 yang belum diimplementasikan **tidak dipalsukan**. Game berhenti
  dan melaporkan `DLL!Fungsi` beserta modul+offset pemanggilnya.
- File game asli tidak pernah diubah. Tulisan game masuk ke overlay per game.
- Tidak ada file game, kode turunan game, atau cache game yang di-commit ke repo ini.
- Tidak ada bypass DRM atau anti-cheat.

## Struktur
```
runtime/   pe/ memory/ cpu/ core/ win32/     runtime C++20 (dipakai host & Android)
app/       launcher Kotlin + Compose, JNI (app/src/main/cpp)
tests/     unit, diferensial CPU, fixture Windows (tests/fixtures/src/*.c)
tools/     awrun (menjalankan EXE di host), gen_diff_cases.py
```

## Build
Semua build berjalan di GitHub Actions (`.github/workflows/build.yml`):
- **host-x64**: semua tes, termasuk tes diferensial terhadap CPU asli.
- **host-arm64**: tes fixture di host ARM64 (ISA yang sama dengan tablet).
- **android**: `assembleDebug`, lalu verifikasi zipalign 16 KiB, apksigner, dan
  alignment segmen ELF. APK diunggah sebagai artifact.

Lokal (Linux): `cmake -S . -B build -G Ninja && cmake --build build && ./build/tests/awtests`
(perlu `mingw-w64`; `gcc-multilib` untuk oracle x86).

Dependensi pihak ketiga: [Zydis](https://github.com/zyantific/zydis) v4.1.1
(MIT, commit `a2278f1d`), hanya untuk decode instruksi.
