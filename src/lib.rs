use std::{collections::HashSet, sync::Arc};

use binaryninja::{
    architecture::Architecture,
    binary_view::{BinaryView, BinaryViewBase},
    command::{AddressCommand, Command, register_command, register_command_for_address},
    disassembly::InstructionTextTokenKind,
    interaction::{
        Form, FormInputField, MessageBoxButtonSet, MessageBoxIcon, run_progress_dialog,
        show_message_box,
    },
};
use parking_lot::Mutex;
use tracing::{error, info, warn};

use crate::{
    signature::{Signature, SignatureStyle},
    template::TemplateContext,
};

mod selection;
mod signature;
mod template;

#[derive(Clone, Copy)]
enum OutputFormat {
    Style(SignatureStyle),
    Template,
}

impl OutputFormat {
    fn render(
        self,
        view: &BinaryView,
        signature: &Signature,
        target: u64,
        candidate: u64,
    ) -> String {
        match self {
            Self::Style(style) => signature.to_formatted(style),
            Self::Template => TemplateContext {
                view,
                signature,
                target,
                candidate,
            }
            .render(),
        }
    }
}

fn find_all_matches(
    view: &BinaryView,
    signature: &Signature,
    progress: &dyn Fn(usize, usize) -> Result<(), ()>,
    max_results: usize,
) -> Vec<u64> {
    const CHUNK: usize = 1024 * 1024;

    let segments = view.segments();
    let total = segments
        .iter()
        .map(|s| s.address_range().end - s.address_range().start)
        .sum::<u64>();

    let mut matches = Vec::new();
    let mut processed = 0u64;
    let mut buf = vec![0u8; CHUNK];

    'outer: for seg in &segments {
        let range = seg.address_range();
        let mut cursor = range.start;

        while cursor < range.end {
            if progress(processed as usize, total as usize).is_err() {
                return matches; // cancelled
            }

            let to_read = (range.end - cursor).min(CHUNK as u64) as usize;
            let read = view.read(&mut buf[..to_read], cursor);

            if read == 0 {
                cursor += to_read as u64;
                processed += to_read as u64;
                continue;
            }

            for i in 0..read {
                let addr = cursor + i as u64;
                if addr + signature.bytes.len() as u64 > range.end {
                    break;
                }

                if signature_matches(view, signature, &buf, i, read, addr) {
                    matches.push(addr);

                    if matches.len() >= max_results {
                        break 'outer;
                    }
                }
            }

            cursor += read as u64;
            processed += read as u64;
        }
    }

    matches.sort_unstable();
    matches.dedup();
    matches
}

fn signature_matches(
    view: &BinaryView,
    signature: &Signature,
    buffer: &[u8],
    i: usize,
    buffer_length: usize,
    base_address: u64,
) -> bool {
    for (j, (&expected, &fixed)) in signature.bytes.iter().zip(&signature.mask).enumerate() {
        if !fixed {
            continue;
        }

        let byte = if i + j < buffer_length {
            buffer[i + j]
        } else {
            let mut byte = 0u8;
            view.read(std::slice::from_mut(&mut byte), base_address + j as u64);
            byte
        };

        if byte != expected {
            return false;
        }
    }

    true
}

fn generate_signature_at(
    view: &BinaryView,
    address: u64,
    max_instructions: usize,
    use_wildcards: bool,
) -> Option<Signature> {
    let arch = view.default_arch()?;
    let mut bytes = Vec::new();
    let mut mask = Vec::new();
    let mut cursor = address;

    for i in 0..max_instructions {
        let instruction_len = view.instruction_len(&arch, cursor).unwrap_or_else(|| {
            warn!("Failed to get instruction length at {cursor:#x} (instr {i})");
            0
        });

        if instruction_len == 0 {
            break;
        }

        let mut instruction_bytes = vec![0u8; instruction_len];
        if view.read(&mut instruction_bytes, cursor) != instruction_len {
            warn!("Short read at {cursor:#x}");
            break;
        }

        let mut instruction_mask = vec![true; instruction_len];

        if use_wildcards {
            // wildcard bytes covered by relocations
            for k in 0..instruction_len {
                if !view.relocations_at(cursor + k as u64).is_empty() {
                    instruction_mask[k] = false;
                }
            }

            // wildcard bytes that encode absolute or relative addresses
            wildcard_address_operands(
                &arch,
                &instruction_bytes,
                cursor,
                instruction_len,
                &mut instruction_mask,
            );
        }

        bytes.extend_from_slice(&instruction_bytes);
        mask.extend_from_slice(&instruction_mask);
        cursor += instruction_len as u64;
    }

    if bytes.is_empty() {
        None
    } else {
        let mut sig = Signature { bytes, mask };
        sig.strip_trailing_wildcards();
        (!sig.bytes.is_empty()).then_some(sig)
    }
}

fn wildcard_address_operands(
    arch: &impl Architecture,
    instruction_bytes: &[u8],
    cursor: u64,
    instruction_len: usize,
    instruction_mask: &mut [bool],
) {
    let tokens = match arch.instruction_text(instruction_bytes, cursor) {
        Some((_, tokens)) => tokens,
        None => return,
    };

    for token in tokens {
        match token.kind {
            InstructionTextTokenKind::PossibleAddress { value, .. }
            | InstructionTextTokenKind::CodeRelativeAddress { value, .. } => {
                let target = value;
                let next_pc = cursor.wrapping_add(instruction_len as u64);
                let rel = target.wrapping_sub(next_pc) as i64;

                // try encodings from widest to narrowest, wildcard on first match
                let matched: Option<(usize, usize)> = None
                    .or_else(|| {
                        try_wildcard(instruction_bytes, &target.to_le_bytes(), 8, instruction_len)
                    })
                    .or_else(|| {
                        try_wildcard(
                            instruction_bytes,
                            &(target as u32).to_le_bytes(),
                            4,
                            instruction_len,
                        )
                    })
                    .or_else(|| {
                        try_wildcard(
                            instruction_bytes,
                            &(rel as i32).to_le_bytes(),
                            4,
                            instruction_len,
                        )
                    })
                    .or_else(|| {
                        try_wildcard(
                            instruction_bytes,
                            &(rel as i16).to_le_bytes(),
                            2,
                            instruction_len,
                        )
                    })
                    // skip the first byte for 1 byte relative offsets
                    .or_else(|| {
                        try_wildcard(
                            &instruction_bytes[1..],
                            &(rel as i8).to_le_bytes(),
                            1,
                            instruction_len,
                        )
                        .map(|(pos, len)| (pos + 1, len))
                    });

                if let Some((pos, len)) = matched {
                    for k in pos..pos + len {
                        instruction_mask[k] = false;
                    }
                }
            }
            InstructionTextTokenKind::Integer { value, .. } => {
                let target = value;
                let matched: Option<(usize, usize)> = None
                    .or_else(|| {
                        try_wildcard(instruction_bytes, &target.to_le_bytes(), 8, instruction_len)
                    })
                    .or_else(|| {
                        try_wildcard(
                            instruction_bytes,
                            &(target as u32).to_le_bytes(),
                            4,
                            instruction_len,
                        )
                    })
                    .or_else(|| {
                        try_wildcard(
                            instruction_bytes,
                            &(target as u16).to_le_bytes(),
                            2,
                            instruction_len,
                        )
                    })
                    .or_else(|| {
                        try_wildcard(
                            &instruction_bytes[1..],
                            &(target as u8).to_le_bytes(),
                            1,
                            instruction_len,
                        )
                        .map(|(pos, len)| (pos + 1, len))
                    });

                if let Some((pos, len)) = matched {
                    for k in pos..pos + len {
                        instruction_mask[k] = false;
                    }
                }
            }
            _ => {}
        }
    }
}

fn try_wildcard(
    haystack: &[u8],
    needle: &[u8],
    width: usize,
    instruction_len: usize,
) -> Option<(usize, usize)> {
    (instruction_len >= width)
        .then(|| {
            haystack
                .windows(needle.len())
                .rposition(|w| w == needle)
                .map(|pos| (pos, width))
        })
        .flatten()
}

fn format_success_message(
    view: &BinaryView,
    target: u64,
    candidate: u64,
    signature: &str,
) -> String {
    if candidate == target {
        if let Some(name) = view
            .functions_containing(target)
            .iter()
            .find(|f| f.start() == target)
            .map(|f| f.symbol().full_name().to_string_lossy().to_string())
        {
            info!("Unique signature for '{name}': {signature}");
            return format!("Unique signature found for {name}:\n\n{signature}");
        }

        info!("Unique signature at {target:#x}: {signature}");
        format!("Unique signature found at {target:#x}:\n\n{signature}")
    } else {
        info!("Unique signature at code ref {candidate:#x} → {target:#x}: {signature}");
        format!(
            "Unique signature found at code reference {candidate:#x} (referencing {target:#x}):\n\n{signature}"
        )
    }
}

fn prompt_style_and_wildcards(title: &str) -> Option<(OutputFormat, bool)> {
    let choices = SignatureStyle::choices()
        .iter()
        .map(|s| s.to_string())
        .chain(["Custom Template (see Settings)".to_string()])
        .collect::<Vec<_>>();

    let last_style = selection::style(choices.len());
    let last_use_wildcards = selection::use_wildcards();

    let mut form = Form::new_with_fields(
        title,
        vec![
            FormInputField::Choice {
                prompt: "Style".into(),
                choices,
                default: Some(last_style),
                value: last_style,
            },
            FormInputField::Checkbox {
                prompt: "Use Wildcards".into(),
                default: Some(last_use_wildcards),
                value: last_use_wildcards,
            },
        ],
    );

    if !form.prompt() {
        return None;
    }

    let style_idx = match form.fields[0] {
        FormInputField::Choice { value, .. } => value,
        _ => unreachable!(),
    };

    let use_wildcards = match form.fields[1] {
        FormInputField::Checkbox { value, .. } => value,
        _ => unreachable!(),
    };

    selection::set_style(style_idx);
    selection::set_use_wildcards(use_wildcards);

    let format = if style_idx == SignatureStyle::choices().len() {
        OutputFormat::Template
    } else {
        OutputFormat::Style(SignatureStyle::from_index(style_idx))
    };

    Some((format, use_wildcards))
}

fn copy_to_clipboard(text: &str) {
    match arboard::Clipboard::new() {
        Ok(mut cb) => {
            if let Err(e) = cb.set_text(text) {
                warn!("arboard set_text failed: {e}");
            } else {
                info!("Copied to clipboard");
            }
        }
        Err(e) => warn!("arboard init failed: {e}"),
    }
}

fn show_result_message_box(msg: &str, is_failure: bool) {
    show_message_box(
        "Signature Maker",
        msg,
        MessageBoxButtonSet::OKButtonSet,
        if is_failure {
            MessageBoxIcon::WarningIcon
        } else {
            MessageBoxIcon::InformationIcon
        },
    );
}

struct MakeSignatureCommand;

impl AddressCommand for MakeSignatureCommand {
    fn action(&self, view: &BinaryView, addr: u64) {
        let Some((format, use_wildcards)) = prompt_style_and_wildcards("Signature Maker Settings")
        else {
            return;
        };

        let view = view.to_owned();
        let target = template::resolve_target(&view, addr);
        let result_msg = Arc::new(Mutex::new(None));
        let signature = Arc::new(Mutex::new(None));

        let msg_out = result_msg.clone();
        let sig_out = signature.clone();

        let _ = run_progress_dialog("Generating signature...", true, move |progress| {
            let mut candidates = vec![addr];

            for code in &view.code_refs_to_addr(target) {
                if !candidates.contains(&code.address) {
                    candidates.push(code.address);
                }

                if candidates.len() > 11 {
                    break;
                }
            }

            for &candidate in &candidates {
                for instruction_count in 1..=250 {
                    let sig = match generate_signature_at(
                        &view,
                        candidate,
                        instruction_count,
                        use_wildcards,
                    ) {
                        Some(s) => s,
                        None => break,
                    };

                    let hits = find_all_matches(&view, &sig, &*progress, 2);
                    if progress(0, 1).is_err() {
                        return; // cancelled
                    }

                    match hits.len() {
                        1 => {
                            let sig_str = format.render(&view, &sig, target, candidate);
                            *sig_out.lock() = Some(sig_str.clone());
                            *msg_out.lock() =
                                Some(format_success_message(&view, target, candidate, &sig_str));
                            return;
                        }
                        0 => break, // signature matched nothing, skip
                        _ => {}     // multiple hits, need more instructions
                    }
                }
            }

            *msg_out.lock() = Some(
                "Failed to find a unique signature for this address or its references.".into(),
            );
        });

        if let Some(sig) = signature.lock().clone() {
            copy_to_clipboard(&sig);
        }

        if let Some(msg) = result_msg.lock().clone() {
            show_result_message_box(&msg, msg.starts_with("Failed"));
        }
    }

    fn valid(&self, _view: &BinaryView, _addr: u64) -> bool {
        true
    }
}

struct FindShortestReferenceSignatureCommand;

impl AddressCommand for FindShortestReferenceSignatureCommand {
    fn action(&self, view: &BinaryView, addr: u64) {
        let Some((format, use_wildcards)) =
            prompt_style_and_wildcards("Find Shortest Reference Signature Settings")
        else {
            return;
        };

        let view_clone = view.to_owned();
        let result_msg = Arc::new(Mutex::new(None));
        let signature = Arc::new(Mutex::new(None));

        let msg_out = result_msg.clone();
        let sig_out = signature.clone();

        let _ = run_progress_dialog(
            "Finding shortest reference signatures...",
            true,
            move |progress| {
                let mut candidate_set = HashSet::new();
                let mut candidates = Vec::new();

                // direct code references
                for code in view_clone.code_refs_to_addr(addr).iter() {
                    if candidate_set.insert(code.address) {
                        candidates.push(code.address);
                    }
                    if candidates.len() >= 500 {
                        break;
                    }
                }

                // data references and their code references (indirect)
                if candidates.len() < 500 {
                    for data in view_clone.data_refs_to_addr(addr).iter() {
                        for code in view_clone.code_refs_to_addr(data.address).iter() {
                            if candidate_set.insert(code.address) {
                                candidates.push(code.address);
                            }
                            if candidates.len() >= 500 {
                                break;
                            }
                        }
                        if candidates.len() >= 500 {
                            break;
                        }
                    }
                }

                if candidates.is_empty() {
                    *msg_out.lock() = Some("No references found for this address.".into());
                    return;
                }

                let mut results = Vec::<(Signature, u64)>::new();

                for &candidate in &candidates {
                    for instruction_count in 1..=250 {
                        let sig = match generate_signature_at(
                            &view_clone,
                            candidate,
                            instruction_count,
                            use_wildcards,
                        ) {
                            Some(s) => s,
                            None => break,
                        };

                        // if we already have 5 results, don't bother with anything longer than the 5th best
                        if results.len() >= 5 && sig.bytes.len() >= results[4].0.bytes.len() {
                            break;
                        }

                        let hits = find_all_matches(&view_clone, &sig, &*progress, 2);
                        if progress(0, 1).is_err() {
                            return; // cancelled
                        }

                        if hits.len() == 1 {
                            results.push((sig, candidate));
                            results.sort_by_key(|(s, _)| s.bytes.len());

                            if results.len() > 5 {
                                results.truncate(5);
                            }
                            break; // found shortest for this candidate
                        }
                    }
                }

                if results.is_empty() {
                    *msg_out.lock() = Some("Failed to find a unique reference signature.".into());
                } else {
                    for (i, (sig, candidate)) in results.iter().enumerate() {
                        info!(
                            "Reference Signature #{} @ {:#x}: {}",
                            i + 1,
                            candidate,
                            format.render(&view_clone, sig, addr, *candidate)
                        );
                    }

                    let (best_sig, best_candidate) = &results[0];
                    let sig_str = format.render(&view_clone, best_sig, addr, *best_candidate);

                    *sig_out.lock() = Some(sig_str.clone());
                    *msg_out.lock() = Some(format_success_message(
                        &view_clone,
                        addr,
                        *best_candidate,
                        &sig_str,
                    ));
                }
            },
        );

        if let Some(sig) = signature.lock().clone() {
            copy_to_clipboard(&sig);
        }

        if let Some(msg) = result_msg.lock().clone() {
            show_result_message_box(
                &msg,
                msg.starts_with("Failed") || msg.starts_with("No references"),
            );
        }
    }

    fn valid(&self, _view: &BinaryView, _addr: u64) -> bool {
        true
    }
}

struct FindSignatureCommand;

impl Command for FindSignatureCommand {
    fn action(&self, view: &BinaryView) {
        let last_input_format = selection::input_format(3);

        let mut form = Form::new_with_fields(
            "Find Signature",
            vec![
                FormInputField::TextLine {
                    prompt: "Signature".into(),
                    default: None,
                    value: None,
                },
                FormInputField::Choice {
                    prompt: "Input Format".into(),
                    choices: vec![
                        "Auto-detect (IDA/x64dbg/Rust)".into(),
                        "C Byte Array".into(),
                        "C Byte Array + Bitmask".into(),
                    ],
                    default: Some(last_input_format),
                    value: last_input_format,
                },
                FormInputField::TextLine {
                    prompt: "Bitmask (Optional, for C-style)".into(),
                    default: None,
                    value: None,
                },
            ],
        );

        if !form.prompt() {
            return;
        }

        let sig_text = match &form.fields[0] {
            FormInputField::TextLine { value, .. } => value.clone().unwrap_or_default(),
            _ => unreachable!(),
        };

        if sig_text.is_empty() {
            return;
        }

        let format_idx = match form.fields[1] {
            FormInputField::Choice { value, .. } => value,
            _ => unreachable!(),
        };

        selection::set_input_format(format_idx);

        let bitmask_text = match &form.fields[2] {
            FormInputField::TextLine { value, .. } => value.clone(),
            _ => None,
        };

        let signature = match format_idx {
            0 => {
                if sig_text.contains('[') || sig_text.contains("0x") {
                    Signature::from_rust_style(&sig_text)
                } else {
                    Signature::from_ida_style(&sig_text)
                }
            }
            1 => Signature::from_c_style(&sig_text, None),
            2 => Signature::from_c_style(&sig_text, bitmask_text.as_deref()),
            _ => unreachable!(),
        };

        let signature = match signature {
            Some(s) => s,
            None => {
                show_message_box(
                    "Error",
                    "Invalid signature format.",
                    MessageBoxButtonSet::OKButtonSet,
                    MessageBoxIcon::ErrorIcon,
                );
                return;
            }
        };

        let view_arc = view.to_owned();
        let matches = Arc::new(Mutex::new(Vec::new()));
        let matches_out = matches.clone();

        let _ = run_progress_dialog("Finding signature...", true, move |progress| {
            *matches_out.lock() = find_all_matches(&view_arc, &signature, &*progress, 1000);
        });

        let hits = matches.lock().clone();

        if hits.is_empty() {
            show_message_box(
                "Signature Maker",
                "No matches found.",
                MessageBoxButtonSet::OKButtonSet,
                MessageBoxIcon::InformationIcon,
            );
            return;
        }

        info!("Found {} match(es):", hits.len());
        let mut msg = format!("Found {} match(es):", hits.len());

        for (i, &addr) in hits.iter().enumerate() {
            let function_name = view
                .functions_containing(addr)
                .iter()
                .next()
                .map(|f| format!(" ({})", f.symbol().full_name().to_string_lossy()))
                .unwrap_or_default();

            info!("  [{}] {addr:#x}{function_name}", i + 1);

            if i < 10 {
                msg.push_str(&format!("\n{addr:#x}{function_name}"));
            }
        }

        if hits.len() > 10 {
            msg.push_str(&format!("\n... and {} more (see log)", hits.len() - 10));
        }

        show_message_box(
            "Signature Maker",
            &msg,
            MessageBoxButtonSet::OKButtonSet,
            MessageBoxIcon::InformationIcon,
        );
    }

    fn valid(&self, _view: &BinaryView) -> bool {
        true
    }
}

struct EditTemplateCommand;

impl Command for EditTemplateCommand {
    fn action(&self, _view: &BinaryView) {
        let current = template::current_template();

        let mut form = Form::new_with_fields(
            "Edit Custom Template",
            vec![
                FormInputField::Label {
                    prompt: "Placeholders: {name}, {name_snake}, {module}, {signature}, {address}, {modifiers}".into(),
                },
                FormInputField::MultilineText {
                    prompt: "Template".into(),
                    default: Some(current.clone()),
                    value: Some(current),
                },
            ],
        );

        if !form.prompt() {
            return;
        }

        if let FormInputField::MultilineText {
            value: Some(value), ..
        } = &form.fields[1]
        {
            template::set_template(value);
            info!("Custom template updated");
        }
    }

    fn valid(&self, _view: &BinaryView) -> bool {
        true
    }
}

#[must_use]
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "C" fn CorePluginInit() -> bool {
    binaryninja::tracing_init!("Signature Maker");

    std::panic::set_hook(Box::new(|info| {
        let payload = info.payload();

        let message = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "Unknown panic".to_string()
        };

        let location = info
            .location()
            .map(|l| format!(" at {}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_default();

        let full_message = format!("Plugin panicked: {message}{location}");
        error!("{full_message}");

        show_message_box(
            "Signature Maker Panic",
            &full_message,
            MessageBoxButtonSet::OKButtonSet,
            MessageBoxIcon::ErrorIcon,
        );
    }));

    template::register_settings();
    selection::register_settings();

    register_command_for_address(
        "Signature Maker\\Make Signature",
        "Create a unique signature at the selected address",
        MakeSignatureCommand,
    );

    register_command_for_address(
        "Signature Maker\\Find Shortest Reference Signature",
        "Find the shortest unique signature among all references",
        FindShortestReferenceSignatureCommand,
    );

    register_command(
        "Signature Maker\\Find Signature",
        "Search the binary for an IDA-style signature",
        FindSignatureCommand,
    );

    register_command(
        "Signature Maker\\Edit Custom Template",
        "Edit the template used by the Custom Template signature style",
        EditTemplateCommand,
    );

    true
}
