//! Build checks: the rule table and the switches `# check=` sets.
//!
//! Ported from BuildKit v0.33.1 `frontend/dockerfile/linter/linter.go` and
//! `ruleset.go` (Apache-2.0, Copyright The BuildKit Authors). Rule names,
//! descriptions, URLs and message texts are kept word for word: they reach
//! the user as build warnings and the golden vectors compare them.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use std::collections::BTreeSet;

use super::directives::DirectiveParser;
use super::parser::Range;

/// One build-check rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub name: &'static str,
    pub description: &'static str,
    pub url: &'static str,
    /// Off unless `# check=experimental=` names it.
    pub experimental: bool,
    /// Never reported.
    pub deprecated: bool,
}

const fn rule(name: &'static str, description: &'static str, url: &'static str) -> Rule {
    Rule { name, description, url, experimental: false, deprecated: false }
}

pub const STAGE_NAME_CASING: Rule =
    rule("StageNameCasing", "Stage names should be lowercase", "https://docs.docker.com/go/dockerfile/rule/stage-name-casing/");
pub const FROM_AS_CASING: Rule = rule(
    "FromAsCasing",
    "The 'as' keyword should match the case of the 'from' keyword",
    "https://docs.docker.com/go/dockerfile/rule/from-as-casing/",
);
pub const NO_EMPTY_CONTINUATION: Rule = rule(
    "NoEmptyContinuation",
    "Empty continuation lines will become errors in a future release",
    "https://docs.docker.com/go/dockerfile/rule/no-empty-continuation/",
);
pub const CONSISTENT_INSTRUCTION_CASING: Rule = rule(
    "ConsistentInstructionCasing",
    "All commands within the Dockerfile should use the same casing (either upper or lower)",
    "https://docs.docker.com/go/dockerfile/rule/consistent-instruction-casing/",
);
pub const DUPLICATE_STAGE_NAME: Rule =
    rule("DuplicateStageName", "Stage names should be unique", "https://docs.docker.com/go/dockerfile/rule/duplicate-stage-name/");
pub const RESERVED_STAGE_NAME: Rule = rule(
    "ReservedStageName",
    "Reserved words should not be used as stage names",
    "https://docs.docker.com/go/dockerfile/rule/reserved-stage-name/",
);
pub const JSON_ARGS_RECOMMENDED: Rule = rule(
    "JSONArgsRecommended",
    "JSON arguments recommended for ENTRYPOINT/CMD to prevent unintended behavior related to OS signals",
    "https://docs.docker.com/go/dockerfile/rule/json-args-recommended/",
);
pub const MAINTAINER_DEPRECATED: Rule = rule(
    "MaintainerDeprecated",
    "The MAINTAINER instruction is deprecated, use a label instead to define an image author",
    "https://docs.docker.com/go/dockerfile/rule/maintainer-deprecated/",
);
pub const UNDEFINED_ARG_IN_FROM: Rule =
    rule("UndefinedArgInFrom", "FROM command must use declared ARGs", "https://docs.docker.com/go/dockerfile/rule/undefined-arg-in-from/");
pub const WORKDIR_RELATIVE_PATH: Rule = rule(
    "WorkdirRelativePath",
    "Relative workdir without an absolute workdir declared within the build can have unexpected results if the base image changes",
    "https://docs.docker.com/go/dockerfile/rule/workdir-relative-path/",
);
pub const UNDEFINED_VAR: Rule =
    rule("UndefinedVar", "Variables should be defined before their use", "https://docs.docker.com/go/dockerfile/rule/undefined-var/");
pub const MULTIPLE_INSTRUCTIONS_DISALLOWED: Rule = rule(
    "MultipleInstructionsDisallowed",
    "Multiple instructions of the same type should not be used in the same stage",
    "https://docs.docker.com/go/dockerfile/rule/multiple-instructions-disallowed/",
);
pub const LEGACY_KEY_VALUE_FORMAT: Rule = rule(
    "LegacyKeyValueFormat",
    "Legacy key/value format with whitespace separator should not be used",
    "https://docs.docker.com/go/dockerfile/rule/legacy-key-value-format/",
);
/// Upstream gives this rule no URL.
pub const INVALID_BASE_IMAGE_PLATFORM: Rule =
    rule("InvalidBaseImagePlatform", "Base image platform does not match expected target platform", "");
pub const REDUNDANT_TARGET_PLATFORM: Rule = rule(
    "RedundantTargetPlatform",
    "Setting platform to predefined $TARGETPLATFORM in FROM is redundant as this is the default behavior",
    "https://docs.docker.com/go/dockerfile/rule/redundant-target-platform/",
);
pub const SECRETS_USED_IN_ARG_OR_ENV: Rule = rule(
    "SecretsUsedInArgOrEnv",
    "Sensitive data should not be used in the ARG or ENV commands",
    "https://docs.docker.com/go/dockerfile/rule/secrets-used-in-arg-or-env/",
);
pub const INVALID_DEFAULT_ARG_IN_FROM: Rule = rule(
    "InvalidDefaultArgInFrom",
    "Default value for global ARG results in an empty or invalid base image name",
    "https://docs.docker.com/go/dockerfile/rule/invalid-default-arg-in-from/",
);
pub const FROM_PLATFORM_FLAG_CONST_DISALLOWED: Rule = rule(
    "FromPlatformFlagConstDisallowed",
    "FROM --platform flag should not use a constant value",
    "https://docs.docker.com/go/dockerfile/rule/from-platform-flag-const-disallowed/",
);
pub const COPY_IGNORED_FILE: Rule = rule(
    "CopyIgnoredFile",
    "Attempting to Copy file that is excluded by .dockerignore",
    "https://docs.docker.com/go/dockerfile/rule/copy-ignored-file/",
);
pub const INVALID_DEFINITION_DESCRIPTION: Rule = Rule {
    experimental: true,
    ..rule(
        "InvalidDefinitionDescription",
        "Comment for build stage or argument should follow the format: `# <arg/stage name> <description>`. If this is not intended to be a description comment, add an empty line or comment between the instruction and the comment.",
        "https://docs.docker.com/go/dockerfile/rule/invalid-definition-description/",
    )
};
pub const EXPOSE_PROTO_CASING: Rule = rule(
    "ExposeProtoCasing",
    "Protocol in EXPOSE instruction should be lowercase",
    "https://docs.docker.com/go/dockerfile/rule/expose-proto-casing/",
);
pub const EXPOSE_INVALID_FORMAT: Rule = rule(
    "ExposeInvalidFormat",
    "IP address and host-port mapping should not be used in EXPOSE instruction. This will become an error in a future release",
    "https://docs.docker.com/go/dockerfile/rule/expose-invalid-format/",
);

/// Every rule, in upstream's order.
pub const ALL_RULES: &[Rule] = &[
    STAGE_NAME_CASING,
    FROM_AS_CASING,
    NO_EMPTY_CONTINUATION,
    CONSISTENT_INSTRUCTION_CASING,
    DUPLICATE_STAGE_NAME,
    RESERVED_STAGE_NAME,
    JSON_ARGS_RECOMMENDED,
    MAINTAINER_DEPRECATED,
    UNDEFINED_ARG_IN_FROM,
    WORKDIR_RELATIVE_PATH,
    UNDEFINED_VAR,
    MULTIPLE_INSTRUCTIONS_DISALLOWED,
    LEGACY_KEY_VALUE_FORMAT,
    INVALID_BASE_IMAGE_PLATFORM,
    REDUNDANT_TARGET_PLATFORM,
    SECRETS_USED_IN_ARG_OR_ENV,
    INVALID_DEFAULT_ARG_IN_FROM,
    FROM_PLATFORM_FLAG_CONST_DISALLOWED,
    COPY_IGNORED_FILE,
    INVALID_DEFINITION_DESCRIPTION,
    EXPOSE_PROTO_CASING,
    EXPOSE_INVALID_FORMAT,
];

/// Message texts, one function per rule that formats arguments.
pub mod msg {
    pub fn stage_name_casing(stage: &str) -> String {
        format!("Stage name '{stage}' should be lowercase")
    }
    pub fn from_as_casing(from: &str, as_word: &str) -> String {
        format!("'{as_word}' and '{from}' keywords' casing do not match")
    }
    pub fn no_empty_continuation() -> String {
        "Empty continuation line".to_string()
    }
    pub fn consistent_instruction_casing(violating: &str, correct: &str) -> String {
        format!("Command '{violating}' should match the case of the command majority ({correct})")
    }
    pub fn duplicate_stage_name(stage: &str) -> String {
        format!("Duplicate stage name {}, stage names should be unique", super::super::quote::go_quote(stage))
    }
    pub fn reserved_stage_name(stage: &str) -> String {
        format!("Stage name should not use the same name as reserved stage {}", super::super::quote::go_quote(stage))
    }
    pub fn json_args_recommended(instruction: &str) -> String {
        format!("JSON arguments recommended for {instruction} to prevent unintended behavior related to OS signals")
    }
    pub fn maintainer_deprecated() -> String {
        "Maintainer instruction is deprecated in favor of using label".to_string()
    }
    pub fn undefined_arg_in_from(base_arg: &str, suggest: &str) -> String {
        let mut out = format!("FROM argument '{base_arg}' is not declared");
        if !suggest.is_empty() {
            out += &format!(" (did you mean {suggest}?)");
        }
        out
    }
    pub fn workdir_relative_path(workdir: &str) -> String {
        format!("Relative workdir {} can have unexpected results if the base image changes", super::super::quote::go_quote(workdir))
    }
    pub fn undefined_var(arg: &str, suggest: &str) -> String {
        let mut out = format!("Usage of undefined variable '${arg}'");
        if !suggest.is_empty() {
            out += &format!(" (did you mean ${suggest}?)");
        }
        out
    }
    pub fn multiple_instructions_disallowed(instruction: &str) -> String {
        format!("Multiple {instruction} instructions should not be used in the same stage because only the last one will be used")
    }
    pub fn legacy_key_value_format(cmd: &str) -> String {
        format!("\"{cmd} key=value\" should be used instead of legacy \"{cmd} key value\" format")
    }
    pub fn invalid_base_image_platform(image: &str, expected: &str, actual: &str) -> String {
        let q = super::super::quote::go_quote;
        format!("Base image {image} was pulled with platform {}, expected {} for current build", q(actual), q(expected))
    }
    pub fn redundant_target_platform(platform_var: &str) -> String {
        format!("Setting platform to predefined {platform_var} in FROM is redundant as this is the default behavior")
    }
    pub fn secrets_used_in_arg_or_env(instruction: &str, key: &str) -> String {
        format!("Do not use ARG or ENV instructions for sensitive data ({instruction} {})", super::super::quote::go_quote(key))
    }
    pub fn invalid_default_arg_in_from(base_name: &str) -> String {
        format!("Default value for ARG {base_name} results in empty or invalid base image name")
    }
    pub fn from_platform_flag_const_disallowed(platform: &str) -> String {
        format!("FROM --platform flag should not use constant value {}", super::super::quote::go_quote(platform))
    }
    pub fn copy_ignored_file(cmd: &str, file: &str) -> String {
        format!("Attempting to {cmd} file {} that is excluded by .dockerignore", super::super::quote::go_quote(file))
    }
    pub fn invalid_definition_description(instruction: &str, def_name: &str) -> String {
        format!("Comment for {instruction} should follow the format: `# {def_name} <description>`")
    }
    pub fn expose_proto_casing(port: &str) -> String {
        format!("Defined protocol '{port}' in EXPOSE instruction should be lowercase")
    }
    pub fn expose_invalid_format(port: &str) -> String {
        format!("EXPOSE instruction should not define an IP address or host-port mapping, found '{port}'")
    }
}

/// A warning raised by a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintWarning {
    pub rule: String,
    pub description: String,
    pub url: String,
    pub message: String,
    pub location: Vec<Range>,
}

/// What `# check=` (or the `BUILDKIT_DOCKERFILE_CHECK` build arg) sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LintConfig {
    pub experimental_all: bool,
    pub experimental_rules: Vec<String>,
    /// `error=true`: the build fails when any rule fired.
    pub return_as_error: bool,
    pub skip_all: bool,
    pub skip_rules: Vec<String>,
}

/// Reads the value of a `check` directive, e.g. `skip=A,B;error=true`.
pub fn parse_lint_options(check: &str) -> Result<LintConfig, String> {
    let check = check.trim();
    let mut cfg = LintConfig::default();
    if check.is_empty() {
        return Ok(cfg);
    }
    for p in check.splitn(3, ';') {
        let Some((k, v)) = p.split_once('=') else {
            return Err(format!("invalid check option {}", super::quote::go_quote(p)));
        };
        let split = |v: &str| v.split(',').map(|r| r.trim().to_string()).collect::<Vec<_>>();
        match k.trim() {
            "skip" => {
                let v = v.trim();
                if v == "all" {
                    cfg.skip_all = true;
                } else {
                    cfg.skip_rules = split(v);
                }
            }
            "experimental" => {
                let v = v.trim();
                if v == "all" {
                    cfg.experimental_all = true;
                } else {
                    cfg.experimental_rules = split(v);
                }
            }
            "error" => match parse_go_bool(v.trim()) {
                Some(b) => cfg.return_as_error = b,
                None => {
                    return Err(format!(
                        "failed to parse check option {}: strconv.ParseBool: parsing {}: invalid syntax",
                        super::quote::go_quote(p),
                        super::quote::go_quote(v.trim())
                    ))
                }
            },
            k => return Err(format!("invalid check option {}", super::quote::go_quote(k))),
        }
    }
    Ok(cfg)
}

/// `strconv.ParseBool`.
pub(crate) fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

impl LintConfig {
    fn merged(&self, other: &LintConfig) -> LintConfig {
        let mut c = self.clone();
        c.experimental_all |= other.experimental_all;
        c.experimental_rules.extend(other.experimental_rules.iter().cloned());
        c.skip_all |= other.skip_all;
        c.skip_rules.extend(other.skip_rules.iter().cloned());
        c
    }

    /// The config for one instruction: a `# check=` comment right above it
    /// adds to the file's (only the first such comment counts, and one that
    /// does not parse is ignored).
    pub fn for_comments(&self, comments: &[String]) -> LintConfig {
        for comment in comments {
            let mut p = DirectiveParser::new();
            p.set_comment("");
            let d = match p.parse_line(comment.as_bytes()) {
                Ok(Some(d)) if d.name == "check" => d,
                _ => continue,
            };
            let v = d.value.split(' ').next().unwrap_or("");
            return match parse_lint_options(v) {
                Ok(other) => self.merged(&other),
                Err(_) => self.clone(),
            };
        }
        self.clone()
    }

    fn allows(&self, rule: &Rule) -> bool {
        if rule.deprecated {
            return false;
        }
        if rule.experimental {
            self.experimental_all || self.experimental_rules.iter().any(|r| r == rule.name)
        } else {
            !(self.skip_all || self.skip_rules.iter().any(|r| r == rule.name))
        }
    }
}

/// Collects the warnings of one build.
#[derive(Debug, Clone, Default)]
pub struct Linter {
    pub config: LintConfig,
    pub warnings: Vec<LintWarning>,
    called: BTreeSet<String>,
}

impl Linter {
    pub fn new(config: LintConfig) -> Linter {
        Linter { config, warnings: Vec::new(), called: BTreeSet::new() }
    }

    /// Reports `rule` unless the file's config turns it off.
    pub fn run(&mut self, rule: &Rule, location: Vec<Range>, message: Option<String>) {
        let config = self.config.clone();
        self.run_with(&config, rule, location, message);
    }

    /// Reports `rule` under a per-instruction config (see `for_comments`).
    pub fn run_with(&mut self, config: &LintConfig, rule: &Rule, location: Vec<Range>, message: Option<String>) {
        if !config.allows(rule) {
            return;
        }
        self.called.insert(rule.name.to_string());
        self.warnings.push(LintWarning {
            rule: rule.name.to_string(),
            description: rule.description.to_string(),
            url: rule.url.to_string(),
            message: message.unwrap_or_else(|| rule.description.to_string()),
            location,
        });
    }

    /// The failure `error=true` asks for. Rules are listed sorted; upstream
    /// lists them in map order.
    pub fn error(&self) -> Option<String> {
        if !self.config.return_as_error || self.called.is_empty() {
            return None;
        }
        Some(format!("lint violation found for rules: {}", self.called.iter().cloned().collect::<Vec<_>>().join(", ")))
    }
}
