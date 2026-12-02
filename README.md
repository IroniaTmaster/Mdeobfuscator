English | [Português](README.pt-BR.md)

# Mdeobfuscator

Unity IL2CPP reverse engineering

Dumper written in **C++** and **C#** for analysis, structural verification, and decryption of obfuscated `global-metadata.dat` files protected with the Mfuscator plugin, with **dnSpy**-compatible DummyDLL generation - supporting (IL2CPP v29 / v31).

## Key Features

- **Interactive process selector:** when launched with no arguments, lists active Windows processes with arrow-key navigation (`↑` / `↓`) and automatically highlights processes with `GameAssembly.dll` loaded (`[IL2CPP]`).
- **Dynamic & static reconstruction:** supports live memory extraction on Windows (`GameAssembly.dll`) and local reconstruction from ELF (`libil2cpp.so`) or PE (`GameAssembly.dll`) binaries, plus a binary-free `--auto` mode.
- **Verification & auto-heal (`--verify`):** validates all 31 metadata tables, tokens, type indices, and compressed blobs, automatically repairing structural offsets.
- **Built-in dummyDLL compiler (`Mdeobfuscator.Compiler`):** generates `.NET` assemblies via `Mono.Cecil` following ECMA-335 rules.
- **Configurable `Il2CppDumper.exe` integration:** prompts for and saves the `Il2CppDumper.exe` path on first startup (in `%LOCALAPPDATA%\Mdeobfuscator\config.ini`) or via `--set-dumper`.
- **Android APK:** available in [Releases](https://github.com/IroniaTmaster/Mdeobfuscator/releases) (the Android source code is not public for now).

(The program has only been tested with Mfuscator versions 2.0.6 and 2.1.0. Therefore, **it is highly likely that it is not compatible with newer versions of the protector, which switched to a SaaS model.**)

## Requirements & Building

- **Visual Studio** with **MSVC (`v145`)**, **C++20**, and **Windows 10 SDK**
- **.NET 10 SDK**

Open [Mdeobfuscator.slnx](Mdeobfuscator.slnx) in Visual Studio and build in **`Release | x64`**.  
Both `Mdeobfuscator.exe` and `Mdeobfuscator.Compiler.exe` are built into the same output directory (`x64\Release\`).

Or via CLI:

```powershell
MSBuild.exe Mdeobfuscator.slnx /p:Configuration=Release /p:Platform=x64
```

## Commands

| Command | Description |
| :--- | :--- |
| `Mdeobfuscator.exe` | Opens the interactive process selector (`↑`/`↓`, `Enter`, `R` refresh, `Esc` exit) |
| `Mdeobfuscator.exe --help` | Displays all available options |
| `Mdeobfuscator.exe --set-dumper <path>` | Saves/updates the `Il2CppDumper.exe` path |
| `Mdeobfuscator.exe --process <Name.exe> [--out <out.dat>]` | Attaches directly to the specified process |
| `Mdeobfuscator.exe --reconstruct <binary> <metadata> [out.dat]` | Static reconstruction (`--static` alias) |
| `Mdeobfuscator.exe --reconstruct-legacy <binary> <metadata> [out.dat]` | Static reconstruction with raw verbose logs |
| `Mdeobfuscator.exe --auto <metadata> [out.dat]` | Auto-discovery without a binary (`--reconstruct-auto`) |
| `Mdeobfuscator.exe --verify <binary> <metadata.dat>` | Verifies, repairs tables, and generates `DumpOutput_dnSpy` |
| `Mdeobfuscator.Compiler.exe [metadata.dat] [DummyDll] [binary]` | Compiles DummyDLLs directly from reconstructed metadata |

<img width="1280" height="720" alt="2026-12-01_16h27_40" src="https://github.com/user-attachments/assets/466489ea-b8a9-4d6a-956c-c6c6716e61c2" />

## Notice

This project is intended exclusively for research and file decryption analysis.  
Check out my older repository as well: [Descrypt-global-metadata.dat](https://github.com/IroniaTheMaster/Descrypt-global-metadata.dat).

## Credits & Inspirations

- [Perfare/Il2CppDumper](https://github.com/Perfare/Il2CppDumper)
- [Katy's Code — Finding obfuscated global-metadata](https://katyscode.wordpress.com/2021/02/23/il2cpp-finding-obfuscated-global-metadata/)

<img width="2752" height="1536" alt="thosewhoknow" src="https://github.com/user-attachments/assets/190bf6ad-cd25-4645-9f3c-6bc569445a9e" />
