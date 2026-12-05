#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureStyle {
    Ida,
    X64Dbg,
    CByteArrayStringMask,
    CRawBytesBitmask,
    RustByteArrayStringMask,
    RustRawBytesBitmask,
}

impl SignatureStyle {
    pub fn choices() -> Vec<&'static str> {
        vec![
            "IDA Style (48 89 5C 24 ?)",
            "x64dbg Style (48 89 5C 24 ??)",
            "C Byte Array + String mask (\\xE8\\x00... x????)",
            "C Raw Bytes + Bitmask (0xE8, 0x00... 0b11...)",
            "Rust Byte Array + String mask ([0xE8, 0x00...] x????)",
            "Rust Raw Bytes + Bitmask ([0xE8, 0x00...] 0b11...)",
        ]
    }

    pub fn from_index(index: usize) -> Self {
        match index {
            0 => Self::Ida,
            1 => Self::X64Dbg,
            2 => Self::CByteArrayStringMask,
            3 => Self::CRawBytesBitmask,
            4 => Self::RustByteArrayStringMask,
            5 => Self::RustRawBytesBitmask,
            _ => Self::Ida,
        }
    }
}

#[derive(Clone)]
pub struct Signature {
    pub bytes: Vec<u8>,
    pub mask: Vec<bool>,
}

impl Signature {
    pub fn from_ida_style(signature: &str) -> Option<Self> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();

        for token in signature.split_whitespace() {
            if token == "?" || token == "??" {
                bytes.push(0);
                mask.push(false);
            } else {
                bytes.push(u8::from_str_radix(token, 16).ok()?);
                mask.push(true);
            }
        }

        (!bytes.is_empty()).then_some(Signature { bytes, mask })
    }

    pub fn from_c_style(signature: &str, bitmask: Option<&str>) -> Option<Self> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();

        // extract hex bytes like
        let hex_pattern = signature.replace("\"", "").replace(" ", "");
        let mut i = 0;

        while i < hex_pattern.len() {
            if hex_pattern[i..].starts_with("\\x") && i + 3 < hex_pattern.len() {
                if let Ok(b) = u8::from_str_radix(&hex_pattern[i + 2..i + 4], 16) {
                    bytes.push(b);
                    mask.push(true);
                    i += 4;

                    continue;
                }
            }

            i += 1;
        }

        if let Some(m) = bitmask {
            let m = m.replace("\"", "").replace(" ", "");

            if m.len() == bytes.len() {
                for (i, c) in m.chars().enumerate() {
                    mask[i] = c == 'x';
                }
            }
        }

        (!bytes.is_empty()).then_some(Signature { bytes, mask })
    }

    pub fn from_rust_style(signature: &str) -> Option<Self> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();

        let clean = signature
            .replace("[", "")
            .replace("]", "")
            .replace("0x", "")
            .replace(",", " ");

        for token in clean.split_whitespace() {
            if let Ok(b) = u8::from_str_radix(token, 16) {
                bytes.push(b);
                mask.push(true);
            }
        }

        (!bytes.is_empty()).then_some(Signature { bytes, mask })
    }

    pub fn strip_trailing_wildcards(&mut self) {
        while let Some(&false) = self.mask.last() {
            self.bytes.pop();
            self.mask.pop();
        }
    }

    pub fn to_formatted(&self, style: SignatureStyle) -> String {
        match style {
            SignatureStyle::Ida => self
                .bytes
                .iter()
                .zip(&self.mask)
                .map(|(b, &fixed)| {
                    if fixed {
                        format!("{b:02X}")
                    } else {
                        "?".into()
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
            SignatureStyle::X64Dbg => self
                .bytes
                .iter()
                .zip(&self.mask)
                .map(|(b, &fixed)| {
                    if fixed {
                        format!("{b:02X}")
                    } else {
                        "??".into()
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
            SignatureStyle::CByteArrayStringMask => {
                let bytes = self
                    .bytes
                    .iter()
                    .map(|b| format!("\\x{b:02X}"))
                    .collect::<String>();
                let mask = self
                    .mask
                    .iter()
                    .map(|&fixed| if fixed { 'x' } else { '?' })
                    .collect::<String>();

                format!("{} {}", bytes, mask)
            }
            SignatureStyle::CRawBytesBitmask => {
                let bytes = self
                    .bytes
                    .iter()
                    .map(|b| format!("0x{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let mask = self
                    .mask
                    .iter()
                    .rev()
                    .map(|&fixed| if fixed { '1' } else { '0' })
                    .collect::<String>();

                format!("{} 0b{}", bytes, mask)
            }
            SignatureStyle::RustByteArrayStringMask => {
                let bytes = self
                    .bytes
                    .iter()
                    .map(|b| format!("0x{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let mask = self
                    .mask
                    .iter()
                    .map(|&fixed| if fixed { 'x' } else { '?' })
                    .collect::<String>();

                format!("[{}] {}", bytes, mask)
            }
            SignatureStyle::RustRawBytesBitmask => {
                let bytes = self
                    .bytes
                    .iter()
                    .map(|b| format!("0x{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let mask = self
                    .mask
                    .iter()
                    .rev()
                    .map(|&fixed| if fixed { '1' } else { '0' })
                    .collect::<String>();

                format!("[{}] 0b{}", bytes, mask)
            }
        }
    }
}
