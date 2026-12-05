# Signature Maker

A [Binary Ninja](https://binary.ninja/) plugin to generate and find unique
signatures across multiple formats.

## Description

This plugin helps creating unique byte patterns (signatures) for functions or
code locations. It automatically handles wildcards for relocations and address
operands to ensure signatures are robust across different builds or versions of
a binary.

## Features

- **Make Signature**: Automatically generates the shortest unique signature for
  the selected address, searching up to 250 instructions deep.
- **Find Shortest Reference Signature**: Searches all references (direct and
  indirect)
  to the current address and finds the top 5 shortest unique signatures.
- **Multiple Signature Styles**:
    - **IDA Style**: `48 89 5C 24 ?`
    - **x64dbg Style**: `48 89 5C 24 ??`
    - **C Byte Array + String Mask**:
      `\xE8\x00\x00\x00\x00\x45\x33\xF6 x????xxxx`
    - **C Raw Bytes + Bitmask**:
      `0xE8, 0x00, 0x00, 0x00, 0x00, 0x45, 0x33, 0xF6 0b111111110`
    - **Rust Byte Array + String Mask**: `[0xE8, 0x00, 0x00, 0x00, 0x00] x????`
    - **Rust Raw Bytes + Bitmask**: `[0xE8, 0x00, 0x00, 0x00, 0x00] 0b11111`
    - **Custom Template**: any text you like, see [Custom Templates](#custom-templates)
- **Configurable Wildcarding**: Toggle wildcarding for relocations and
  address operands.
- **Find Signature**: Search the entire binary for a signature with support for
  auto-detection (IDA/x64dbg/Rust) or manual format selection (C-style).

## Installation

### Building

1. Clone the repository.
2. Build the plugin:
   ```bash
   cargo build --release
   ```
3. Copy the resulting library to your Binary Ninja plugins folder:
    - **Linux**: `~/.binaryninja/plugins/`
    - **macOS**: `~/Library/Application Support/Binary Ninja/plugins/`
    - **Windows**: `%APPDATA%\Binary Ninja\plugins\`

## Usage

1. Open a binary in Binary Ninja.
2. **To generate a signature**: Right-click an address and select **Signature
   Maker \ Make Signature**. A dialog will appear allowing you to select the
   signature style and whether to use wildcards.
3. **To find signatures for references**: Right-click an address and select
   **Signature Maker \ Find Shortest Reference Signature**. This will search
   for signatures starting at locations that reference the target address.
4. **To find a signature**: Use the Command Palette (`Ctrl+P` or `Cmd+P`) and
   select **Signature Maker \ Find Signature**. Enter the signature in the
   dialog.

## Custom Templates

Pick **Custom Template** as the style to render the signature through a template.
Edit it via **Signature Maker \ Edit Custom Template** (multi-line) or under
**Settings → Signature Maker**.

| Placeholder    | Value                                                         |
|----------------|---------------------------------------------------------------|
| `{name}`       | Symbol name of the target address                             |
| `{name_snake}` | Name in snake_case, with `g_`/`s_`/`m_` prefixes stripped     |
| `{module}`     | File name of the binary                                       |
| `{signature}`  | IDA-style signature                                           |
| `{address}`    | Target address                                                |
| `{modifiers}`  | Chain that gets from the match address to the target address |

`{modifiers}` is built from these settings, so it fits your pattern-scanning library:

| Setting                 | Default                                         | Used when                                                                                   |
|-------------------------|-------------------------------------------------|---------------------------------------------------------------------------------------------|
| RIP Modifier            | `.rip({operand_offset}, {instruction_length})` | The signature starts at an instruction that references the target with a relative operand |
| RIP Modifier (Defaults) | `.rip()`                                        | Same, but the operand offset and instruction length equal the RIP defaults                  |
| Dereference Modifier    | `.deref()`                                      | The resolved address holds a pointer to the target                                          |
| Offset Modifier         | `.offset({offset})`                             | The target is a fixed distance from the resolved address                                    |

The RIP defaults (operand offset `3`, instruction length `7`) match a
`mov`/`lea reg, [rip+X]`. Anything else gets explicit arguments, so a
`call sub_413770` (`E8 ? ? ? ?`) produces `ptr.rip(1, 5)`.

With the default template, a signature found at a reference to `g_AllTypeScope`
produces:

```cpp
inline Signature g_all_type_scope("all_type_scope",
    "libschemasystem.so",
    "4C 8D 3D ? ? ? ? 41 89 C6",
    [](rbk::Ptr ptr) { return ptr.rip(); });
```

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
