[English](README.md) | Português

# Mdeobfuscator

Unity il2cpp engenharia reversa

Dumper escrito em **C++** e **C#** para análise, verificação estrutural e descriptografia da `global-metadata.dat` ofuscada e protegida com o plugin Mfuscator, com geração de DummyDLLs compatíveis com **dnSpy** - suporte com (IL2CPP v29 / v31).

## Principais Recursos

- **Seletor interativo de processos:** ao executar sem argumentos, lista os processos ativos no Windows com navegação pelas setas (`↑` / `↓`) e destaca automaticamente processos com a Dll `GameAssembly.dll` carregada (`[IL2CPP]`).
- **Reconstrução dinâmica e estática:** suporta extração em memória no Windows (`GameAssembly.dll`) e reconstrução local a partir de binários ELF (`libil2cpp.so`) ou PE (`GameAssembly.dll`), além do modo `--auto` sem binário.
- **Verificação e auto-reparo (`--verify`):** valida as 31 tabelas de metadados, tokens, índices de tipos e blobs comprimidos, corrigindo desvios estruturais automaticamente.
- **Compilador próprio de dummyDLL (`Mdeobfuscator.Compiler`):** gera assemblies `.NET` via `Mono.Cecil` seguindo regras ECMA-335.
- **Integração configurável com `Il2CppDumper.exe`:** solicita e salva o caminho do `Il2CppDumper.exe` na primeira inicialização (em `%LOCALAPPDATA%\Mdeobfuscator\config.ini`) ou via `--set-dumper`.
- **APK para Android:** disponível em [Releases](https://github.com/IroniaTmaster/Mdeobfuscator/releases) (o código-fonte da versão Android não será público por enquanto).

(O programa foi testado apenas com as versões 2.0.6 e 2.1.0 do Mfuscator. Portanto, **é altamente provável que não seja compatível com versões mais recentes do protetor, cujo virou o modelo SaaS.**)

## Requisitos e Compilação

- **Visual Studio** com toolset **MSVC (`v145`)**, **C++20** e **Windows 10 SDK**
- **.NET 10 SDK**

Abra [Mdeobfuscator.slnx](Mdeobfuscator.slnx) no Visual Studio e compile em **`Release | x64`**.  
A compilação gera automaticamente `Mdeobfuscator.exe` e `Mdeobfuscator.Compiler.exe` na mesma pasta de saída (`x64\Release\`).

Ou via linha de comando:

```powershell
MSBuild.exe Mdeobfuscator.slnx /p:Configuration=Release /p:Platform=x64
```

## Comandos

| Comando | Descrição |
| :--- | :--- |
| `Mdeobfuscator.exe` | Abre o seletor interativo de processos (`↑`/`↓`, `Enter`, `R` atualizar, `Esc` sair) |
| `Mdeobfuscator.exe --help` | Exibe todos os parâmetros disponíveis |
| `Mdeobfuscator.exe --set-dumper <caminho>` | Salva/atualiza o caminho do `Il2CppDumper.exe` |
| `Mdeobfuscator.exe --process <Nome.exe> [--out <saida.dat>]` | Anexa diretamente ao processo informado |
| `Mdeobfuscator.exe --reconstruct <binario> <metadata> [saida.dat]` | Reconstrução estática (`--static` como alias) |
| `Mdeobfuscator.exe --reconstruct-legacy <binario> <metadata> [saida.dat]` | Reconstrução estática com logs detalhados brutos |
| `Mdeobfuscator.exe --auto <metadata> [saida.dat]` | Auto-descoberta sem arquivo binário (`--reconstruct-auto`) |
| `Mdeobfuscator.exe --verify <binario> <metadata.dat>` | Verifica, repara tabelas e gera `DumpOutput_dnSpy` |
| `Mdeobfuscator.Compiler.exe [metadata.dat] [DummyDll] [binario]` | Compila DummyDLLs diretamente a partir de um metadata |

<img width="1280" height="720" alt="2026-12-01_16h27_40" src="https://github.com/user-attachments/assets/466489ea-b8a9-4d6a-956c-c6c6716e61c2" />

## Aviso

Este projeto destina-se exclusivamente à pesquisa e à descriptografia de arquivos.  
Aproveite e dê uma olhada no meu antigo repositório: [Descrypt-global-metadata.dat](https://github.com/IroniaTheMaster/Descrypt-global-metadata.dat).

## Créditos e Inspirações

- [Perfare/Il2CppDumper](https://github.com/Perfare/Il2CppDumper)
- [Katy's Code — Finding obfuscated global-metadata](https://katyscode.wordpress.com/2021/02/23/il2cpp-finding-obfuscated-global-metadata/)

<img width="2752" height="1536" alt="thosewhoknow" src="https://github.com/user-attachments/assets/c54ae338-134d-45fb-badf-c32897715477" />
