//! Inputs as deep or as long as a build may be given, read on a thread
//! with an ordinary stack (the engine's connection threads have 2 MiB):
//! a `.dockerignore` pattern against a path of 4095 bytes, a shell
//! substitution over a long value, and an exec form nested as deep as
//! Go's JSON reader takes. Each one answers or is refused; none crashes.

use kiri_forge::context::PatternMatcher;
use kiri_forge::dockerfile::shell::{Env, Lex};

const STACK: usize = 2 << 20;

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new().stack_size(STACK).spawn(f).unwrap().join().unwrap()
}

/// `d/d/.../d/f`: a path as long as a context may hold.
fn long_path() -> Vec<u8> {
    let mut p = b"d/".repeat(2046);
    p.extend_from_slice(b"f");
    assert_eq!(p.len(), 4093);
    p
}

#[test]
fn an_ignore_pattern_matches_a_path_of_4095_bytes() {
    on_small_stack(|| {
        let path = long_path();
        // `*` and `**` in the middle make a regexp, not a prefix or suffix test
        let m = PatternMatcher::new(&["d/**/d/?"]).unwrap();
        assert!(m.matches(&path).unwrap());
        let m = PatternMatcher::new(&["d/**/x*"]).unwrap();
        assert!(!m.matches(&path).unwrap());
        let m = PatternMatcher::new(&["**/d/f", "!d/**/?"]).unwrap();
        assert!(!m.matches(&path).unwrap());
    });
}

#[test]
fn a_shell_substitution_over_a_long_value_answers() {
    on_small_stack(|| {
        let v = format!("{}f", "d/".repeat(20000));
        let env = Env::from_slice(&[format!("V={v}")]);
        let lex = Lex::new('\\');
        let (out, _) = lex.process_word("${V#*/}", &env).unwrap();
        assert_eq!(out.len(), v.len() - 2);
        let (out, _) = lex.process_word("${V##*/}", &env).unwrap();
        assert_eq!(out, "f");
        let (out, _) = lex.process_word("${V%%/*}", &env).unwrap();
        assert_eq!(out, "d");
        let (out, _) = lex.process_word("${V/d\\/f/x}", &env).unwrap();
        assert!(out.ends_with("d/x"));
    });
}

#[test]
fn a_shell_substitution_too_large_to_match_is_refused() {
    on_small_stack(|| {
        // 2^14 pattern tokens by 2^15 characters: past the bound, refused
        let v = "a".repeat(1 << 15);
        let env = Env::from_slice(&[format!("V={v}")]);
        let pat = "?".repeat(1 << 14);
        let e = Lex::new('\\').process_word(&format!("${{V#{pat}}}"), &env).unwrap_err();
        assert!(e.contains("too long"), "{e}");
    });
}

fn exec_form(depth: usize) -> String {
    format!("FROM scratch\nCMD [\"a\", {}{}]\n", "[".repeat(depth), "]".repeat(depth))
}

/// CMD's words, and whether they were read as the exec form; or the
/// parser's error.
fn cmd_of(dockerfile: &str) -> Result<(Vec<String>, bool), String> {
    let r = kiri_forge::dockerfile::parser::parse(dockerfile.as_bytes()).map_err(|e| e.message)?;
    let node = &r.ast.children[1];
    Ok((node.next.iter().map(|n| n.value.clone()).collect(), node.json))
}

/// Within Go's 10000 levels the text is JSON, and an array holding
/// anything but strings is refused, as BuildKit refuses it.
#[test]
fn an_exec_form_nested_as_deep_as_go_takes_is_read_as_json() {
    on_small_stack(|| {
        let e = cmd_of(&exec_form(9998)).unwrap_err();
        assert!(e.contains("arrays must be comprised of strings only"), "{e}");
    });
}

/// Deeper, Go's reader gives up and the line is the shell form.
#[test]
fn an_exec_form_nested_deeper_than_go_takes_is_the_shell_form() {
    on_small_stack(|| {
        let (words, json) = cmd_of(&exec_form(20_000)).unwrap();
        assert!(!json);
        assert_eq!(words.len(), 1);
        assert!(words[0].starts_with("[\"a\", [[["));
    });
}

/// A converter's image source that has no images: these Dockerfiles
/// start from scratch.
struct NoImages;

impl kiri_forge::ports::ImageSource for NoImages {
    fn resolve(&self, r: &str, _: &kiri_forge::ports::Platform) -> Result<kiri_forge::ports::ResolvedImage, kiri_forge::ports::Error> {
        Err(kiri_forge::ports::Error::NotFound(r.into()))
    }
    fn fetch_config(&self, _: &kiri_forge::ports::ResolvedImage) -> Result<Vec<u8>, kiri_forge::ports::Error> {
        Err(kiri_forge::ports::Error::NotFound("config".into()))
    }
    fn fetch_layer(&self, _: &kiri_forge::ports::ResolvedImage, _: &kiri_forge::ports::LayerBlob, _: &mut dyn std::io::Write) -> Result<(), kiri_forge::ports::Error> {
        Err(kiri_forge::ports::Error::NotFound("layer".into()))
    }
}

/// The plan of a Dockerfile or the converter's error text.
fn convert_text(dockerfile: String) -> Result<kiri_forge::convert::plan::Plan, String> {
    let o = kiri_forge::convert::convert(dockerfile.as_bytes(), &kiri_forge::convert::Options::default(), &NoImages);
    o.result.map_err(|e| e.message)
}

/// The converter's error, the head of it (a plan or a long word is not
/// printed whole).
fn convert_err(dockerfile: String) -> String {
    match convert_text(dockerfile) {
        Ok(_) => panic!("converted without an error"),
        Err(e) if e.len() > 400 => format!("{}...{}", &e[..200], &e[e.len() - 200..]),
        Err(e) => e,
    }
}

fn nested_substitution(depth: usize) -> String {
    format!("FROM scratch\nENV X={}v{}\n", "${A:-".repeat(depth), "}".repeat(depth))
}

/// Substitutions nested as deep as the expander takes give the value.
#[test]
fn substitutions_nested_to_the_limit_answer() {
    on_small_stack(|| {
        let depth = kiri_forge::dockerfile::shell::MAX_NESTING;
        let plan = convert_text(nested_substitution(depth)).unwrap();
        assert!(format!("{plan:?}").contains("X=v"));
    });
}

/// 10,000 levels fit in one line of 60 KB: past the limit, the build
/// fails with an error; the thread's stack is never the limit.
#[test]
fn substitutions_nested_10000_deep_are_an_error() {
    on_small_stack(|| {
        let e = convert_err(nested_substitution(10_000));
        assert!(e.contains("nested more than"), "{e}");
        // the same inside double quotes and in a pattern (6,000 levels: one line)
        let e = convert_err(format!("FROM scratch\nENV X=\"{}v{}\"\n", "${A:-\"".repeat(6_000), "\"}".repeat(6_000)));
        assert!(e.contains("nested more than"), "{e}");
        let e = convert_err(format!("FROM scratch\nENV X={}v{}\n", "${A/".repeat(6_000), "/x}".repeat(6_000)));
        assert!(e.contains("nested more than"), "{e}");
    });
}

/// `ONBUILD ONBUILD ...` as long as a logical line may be (continuation
/// lines join into one): read without a stack per word, then refused as
/// BuildKit refuses a chained ONBUILD.
#[test]
fn an_onbuild_chain_as_long_as_a_dockerfile_is_refused() {
    on_small_stack(|| {
        let e = convert_err(format!("FROM scratch\n{}RUN true\n", "ONBUILD \\\n".repeat(200_000)));
        assert!(e.contains("Chaining ONBUILD via `ONBUILD ONBUILD` isn't allowed"), "{e}");
        let r = kiri_forge::dockerfile::parser::parse(format!("FROM scratch\n{}RUN true\n", "ONBUILD ".repeat(8_000)).as_bytes()).unwrap();
        assert!(r.ast.dump().len() > 8_000);
    });
}

/// `ENV A=$A$A` again and again: a value, and a stage's environment,
/// have a size past which the build fails, quickly, instead of taking
/// the engine's memory.
#[test]
fn an_environment_doubled_again_and_again_is_an_error() {
    on_small_stack(|| {
        let mut df = format!("FROM scratch\nENV A={}\n", "a".repeat(60_000));
        for _ in 0..12 {
            df.push_str("ENV A=$A$A\n");
        }
        let t = std::time::Instant::now();
        let e = convert_err(df);
        assert!(e.contains("too large"), "{e}");
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
        // many values each under the bound: the stage's environment is bounded too
        let mut df = format!("FROM scratch\nENV A={}\n", "a".repeat(60_000));
        for _ in 0..5 {
            df.push_str("ENV A=$A$A\n");
        }
        for i in 0..400 {
            df.push_str(&format!("ENV B{i}=$A\n"));
        }
        let e = convert_err(df);
        assert!(e.contains("too large"), "{e}");
    });
}

/// `${V/pattern/x}` over a long value where the pattern never matches:
/// the work grows with value times pattern, not value squared.
#[test]
fn a_replacement_that_never_matches_is_linear_in_the_value() {
    on_small_stack(|| {
        let v = "a".repeat(40_000);
        let env = Env::from_slice(&[format!("V={v}")]);
        for pat in [format!("{}b", "a".repeat(199)), "*b".into(), "a*a*a*b".into()] {
            let t = std::time::Instant::now();
            let (out, _) = Lex::new('\\').process_word(&format!("${{V//{pat}/x}}"), &env).unwrap();
            assert_eq!(out.len(), v.len());
            assert!(t.elapsed() < std::time::Duration::from_secs(2), "{pat}: {:?}", t.elapsed());
        }
    });
}

/// A word whose expansion would pass the bound is refused while it grows.
#[test]
fn a_word_of_many_long_values_is_an_error() {
    on_small_stack(|| {
        let env = Env::from_slice(&[format!("V={}", "a".repeat(1 << 20))]);
        let e = Lex::new('\\').process_word(&"$V".repeat(40), &env).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        let e = Lex::new('\\').process_word(&format!("${{V//a/{}}}", "b".repeat(64)), &env).unwrap_err();
        assert!(e.contains("too large"), "{e}");
    });
}
