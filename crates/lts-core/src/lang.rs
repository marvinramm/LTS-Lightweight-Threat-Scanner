//! UI language for user-facing texts produced by the engine (audit findings).
//! English and German are supported; the default follows the system language.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    De,
}

/// Language setting: follow the system or force one language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LangPref {
    #[default]
    Auto,
    En,
    De,
}

impl LangPref {
    pub fn resolve(self) -> Lang {
        match self {
            LangPref::Auto => Lang::detect(),
            LangPref::En => Lang::En,
            LangPref::De => Lang::De,
        }
    }
}

impl Lang {
    /// Language of the operating system (`LANG`/`LC_*` on Unix, user UI language on Windows).
    pub fn detect() -> Lang {
        Self::from_tag(&sys_locale::get_locale().unwrap_or_default())
    }

    pub fn from_tag(tag: &str) -> Lang {
        if tag.to_ascii_lowercase().starts_with("de") {
            Lang::De
        } else {
            Lang::En
        }
    }

    pub fn is_de(self) -> bool {
        self == Lang::De
    }
}

/// Pick the English or German variant: `tr!(lang, "Hello", "Hallo")`.
/// Works for `&str` literals as well as `format!` expressions.
#[macro_export]
macro_rules! tr {
    ($lang:expr, $en:expr, $de:expr $(,)?) => {
        if $lang.is_de() {
            $de
        } else {
            $en
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags() {
        assert_eq!(Lang::from_tag("de-DE"), Lang::De);
        assert_eq!(Lang::from_tag("de_AT.UTF-8"), Lang::De);
        assert_eq!(Lang::from_tag("en-US"), Lang::En);
        assert_eq!(Lang::from_tag(""), Lang::En);
        assert_eq!(tr!(Lang::De, "a", "b"), "b");
    }
}
