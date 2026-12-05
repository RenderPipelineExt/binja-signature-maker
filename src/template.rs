use binaryninja::{
    architecture::Architecture,
    binary_view::{BinaryView, BinaryViewBase},
    disassembly::InstructionTextTokenKind,
    settings::Settings,
};
use serde_json::json;
use tracing::warn;

use crate::signature::{Signature, SignatureStyle};

const TEMPLATE_KEY: &str = "signatureMaker.template";
const RIP_KEY: &str = "signatureMaker.modifierRip";
const RIP_DEFAULT_KEY: &str = "signatureMaker.modifierRipDefault";
const RIP_DEFAULT_OPERAND_OFFSET_KEY: &str = "signatureMaker.ripDefaultOperandOffset";
const RIP_DEFAULT_INSTRUCTION_LENGTH_KEY: &str = "signatureMaker.ripDefaultInstructionLength";
const DEREF_KEY: &str = "signatureMaker.modifierDeref";
const OFFSET_KEY: &str = "signatureMaker.modifierOffset";

enum Modifier {
    Rip {
        operand_offset: usize,
        instruction_length: usize,
    },
    Deref,
    Offset(i64),
}

pub struct TemplateContext<'a> {
    pub view: &'a BinaryView,
    pub signature: &'a Signature,
    pub target: u64,
    pub candidate: u64,
}

impl Modifier {
    fn render(&self, settings: &Settings) -> String {
        match self {
            Self::Rip {
                operand_offset,
                instruction_length,
            } => {
                let is_default = *operand_offset as u64
                    == settings.get_integer(RIP_DEFAULT_OPERAND_OFFSET_KEY)
                    && *instruction_length as u64
                        == settings.get_integer(RIP_DEFAULT_INSTRUCTION_LENGTH_KEY);

                settings
                    .get_string(if is_default { RIP_DEFAULT_KEY } else { RIP_KEY })
                    .replace("{operand_offset}", &operand_offset.to_string())
                    .replace("{instruction_length}", &instruction_length.to_string())
            }
            Self::Deref => settings.get_string(DEREF_KEY),
            Self::Offset(offset) => settings
                .get_string(OFFSET_KEY)
                .replace("{offset}", &format_offset(*offset)),
        }
    }
}

impl TemplateContext<'_> {
    pub fn render(&self) -> String {
        let settings = Settings::global();

        let name = target_name(self.view, self.target);
        let modifiers = resolve_modifiers(self.view, self.candidate, self.target)
            .iter()
            .map(|m| m.render(&settings))
            .collect::<String>();

        settings
            .get_string(TEMPLATE_KEY)
            .replace("{name_snake}", &to_snake_case(&name))
            .replace("{name}", &name)
            .replace("{module}", &module_name(self.view))
            .replace(
                "{signature}",
                &self.signature.to_formatted(SignatureStyle::Ida),
            )
            .replace("{address}", &format!("{:#X}", self.target))
            .replace("{modifiers}", &modifiers)
    }
}

pub fn register_settings() {
    const DEFAULT_TEMPLATE: &str = concat!(
        "inline Signature g_{name_snake}(\"{name_snake}\",\n",
        "    \"{module}\",\n",
        "    \"{signature}\",\n",
        "    [](rbk::Ptr ptr) { return ptr{modifiers}; });",
    );

    let settings = Settings::global();

    settings.register_group("signatureMaker", "Signature Maker");

    let entries = [
        (
            TEMPLATE_KEY,
            "Custom Template",
            "Output template for the \"Custom Template\" style. Placeholders: {name}, {name_snake}, {module}, {signature}, {address}, {modifiers}. Edit it with \"Signature Maker\\Edit Custom Template\" for multi-line input.",
            json!(DEFAULT_TEMPLATE),
        ),
        (
            RIP_KEY,
            "RIP Modifier",
            "Inserted into {modifiers} when the signature starts at an instruction whose relative operand must be resolved. Placeholders: {operand_offset}, {instruction_length}.",
            json!(".rip({operand_offset}, {instruction_length})"),
        ),
        (
            RIP_DEFAULT_KEY,
            "RIP Modifier (Defaults)",
            "Used instead of \"RIP Modifier\" when the operand offset and instruction length equal the RIP defaults below.",
            json!(".rip()"),
        ),
        (
            RIP_DEFAULT_OPERAND_OFFSET_KEY,
            "RIP Default Operand Offset",
            "Operand offset your RIP helper assumes when called without arguments.",
            json!(3),
        ),
        (
            RIP_DEFAULT_INSTRUCTION_LENGTH_KEY,
            "RIP Default Instruction Length",
            "Instruction length your RIP helper assumes when called without arguments.",
            json!(7),
        ),
        (
            DEREF_KEY,
            "Dereference Modifier",
            "Inserted into {modifiers} when the resolved address holds a pointer to the target.",
            json!(".deref()"),
        ),
        (
            OFFSET_KEY,
            "Offset Modifier",
            "Inserted into {modifiers} when the target is at a fixed distance from the resolved address. Placeholder: {offset}.",
            json!(".offset({offset})"),
        ),
    ];

    for (key, title, description, default) in entries {
        let properties = json!({
            "title": title,
            "type": if default.is_number() { "number" } else { "string" },
            "description": description,
            "default": default,
            "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
        });

        if !settings.register_setting_json(key, &properties.to_string()) {
            warn!("Failed to register setting {key}");
        }
    }
}

pub fn current_template() -> String {
    Settings::global().get_string(TEMPLATE_KEY)
}

pub fn set_template(template: &str) {
    Settings::global().set_string(TEMPLATE_KEY, template);
}

pub fn resolve_target(view: &BinaryView, address: u64) -> u64 {
    let functions = view.functions_containing(address);

    if functions.is_empty() || functions.iter().any(|f| f.start() == address) {
        return address;
    }

    relative_operand(view, address).map_or(address, |(_, _, resolved)| resolved)
}

fn resolve_modifiers(view: &BinaryView, candidate: u64, target: u64) -> Vec<Modifier> {
    if candidate == target {
        return Vec::new();
    }

    let fallback = vec![Modifier::Offset(target.wrapping_sub(candidate) as i64)];

    let Some((operand_offset, instruction_length, resolved)) = relative_operand(view, candidate)
    else {
        return fallback;
    };

    let rip = Modifier::Rip {
        operand_offset,
        instruction_length,
    };

    if resolved == target {
        return vec![rip];
    }

    if read_pointer(view, resolved) == Some(target) {
        return vec![rip, Modifier::Deref];
    }

    vec![rip, Modifier::Offset(target.wrapping_sub(resolved) as i64)]
}

fn relative_operand(view: &BinaryView, address: u64) -> Option<(usize, usize, u64)> {
    let arch = view.default_arch()?;
    let instruction_length = view.instruction_len(&arch, address)?;
    let bytes = view.read_vec(address, instruction_length);

    if bytes.len() != instruction_length || instruction_length < 4 {
        return None;
    }

    let (_, tokens) = arch.instruction_text(&bytes, address)?;
    let next_pc = address.wrapping_add(instruction_length as u64);

    let targets = tokens
        .iter()
        .filter_map(|token| match token.kind {
            InstructionTextTokenKind::PossibleAddress { value, .. }
            | InstructionTextTokenKind::CodeRelativeAddress { value, .. } => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();

    (0..=instruction_length - 4).rev().find_map(|offset| {
        let displacement = i32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
        let resolved = next_pc.wrapping_add_signed(displacement as i64);

        targets
            .contains(&resolved)
            .then_some((offset, instruction_length, resolved))
    })
}

fn read_pointer(view: &BinaryView, address: u64) -> Option<u64> {
    let size = view.address_size();
    let bytes = view.read_vec(address, size);

    match (size, bytes.len()) {
        (8, 8) => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        (4, 4) => Some(u32::from_le_bytes(bytes.try_into().ok()?) as u64),
        _ => None,
    }
}

fn target_name(view: &BinaryView, target: u64) -> String {
    view.symbol_by_address(target)
        .map(|s| s.short_name().to_string_lossy().to_string())
        .unwrap_or_else(|| format!("sub_{target:x}"))
}

fn module_name(view: &BinaryView) -> String {
    let file = view.file();

    file.original_file_path()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| {
            let name = file.display_name();
            name.strip_suffix(".bndb").unwrap_or(&name).to_string()
        })
}

fn to_snake_case(name: &str) -> String {
    let stripped = ["g_", "s_", "m_"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name);

    let chars = stripped.chars().collect::<Vec<_>>();
    let mut out = String::with_capacity(chars.len() + 4);

    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !out.ends_with('_') {
                out.push('_');
            }
            continue;
        }

        if c.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());

            let boundary = prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower);

            if boundary && !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
        }

        out.push(c.to_ascii_lowercase());
    }

    out.trim_matches('_').to_string()
}

fn format_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-{:#X}", offset.unsigned_abs())
    } else {
        format!("{offset:#X}")
    }
}
