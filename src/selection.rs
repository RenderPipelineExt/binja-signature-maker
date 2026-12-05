use binaryninja::settings::Settings;
use serde_json::json;
use tracing::warn;

const STYLE_KEY: &str = "signatureMaker.lastStyle";
const WILDCARDS_KEY: &str = "signatureMaker.lastUseWildcards";
const INPUT_FORMAT_KEY: &str = "signatureMaker.lastInputFormat";

pub fn register_settings() {
    let settings = Settings::global();

    let entries = [
        (
            STYLE_KEY,
            "Last Signature Style",
            "Style selected the last time a signature was created.",
            json!(0),
        ),
        (
            WILDCARDS_KEY,
            "Last Use Wildcards",
            "Whether wildcards were enabled the last time a signature was created.",
            json!(true),
        ),
        (
            INPUT_FORMAT_KEY,
            "Last Find Input Format",
            "Input format selected the last time a signature was searched for.",
            json!(0),
        ),
    ];

    for (key, title, description, default) in entries {
        let properties = json!({
            "title": title,
            "type": if default.is_boolean() { "boolean" } else { "number" },
            "description": description,
            "default": default,
            "hidden": true,
            "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
        });

        if !settings.register_setting_json(key, &properties.to_string()) {
            warn!("Failed to register setting {key}");
        }
    }
}

pub fn style(choice_count: usize) -> usize {
    (Settings::global().get_integer(STYLE_KEY) as usize).min(choice_count - 1)
}

pub fn set_style(index: usize) {
    Settings::global().set_integer(STYLE_KEY, index as u64);
}

pub fn use_wildcards() -> bool {
    Settings::global().get_bool(WILDCARDS_KEY)
}

pub fn set_use_wildcards(value: bool) {
    Settings::global().set_bool(WILDCARDS_KEY, value);
}

pub fn input_format(choice_count: usize) -> usize {
    (Settings::global().get_integer(INPUT_FORMAT_KEY) as usize).min(choice_count - 1)
}

pub fn set_input_format(index: usize) {
    Settings::global().set_integer(INPUT_FORMAT_KEY, index as u64);
}
