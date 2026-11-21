//! Shell-word expansion against BuildKit's results
//! (golden/vectors/shell.json), every Lex mode the frontend uses.

mod dockerfile_common;

use dockerfile_common::{vectors, Score};
use kiri_forge::dockerfile::shell::{Env, Lex};
use serde_json::{json, Map, Value};

fn lex(escape: char, mode: &str) -> Lex {
    let mut l = Lex::new(escape);
    match mode {
        "default" => {}
        "raw_quotes_skip_unset" => {
            l.raw_quotes = true;
            l.skip_unset_env = true;
        }
        "skip_process_quotes" => l.skip_process_quotes = true,
        "heredoc_word" => l.skip_unset_env = true,
        "heredoc_word_raw" => {
            l.skip_unset_env = true;
            l.raw_quotes = true;
        }
        "heredoc_line" => {
            l.raw_quotes = true;
            l.raw_escapes = true;
            l.skip_unset_env = true;
        }
        m => panic!("unknown mode {m}"),
    }
    l
}

fn set(s: &std::collections::BTreeSet<String>, m: &mut Map<String, Value>, key: &str) {
    if !s.is_empty() {
        m.insert(key.into(), json!(s));
    }
}

#[test]
fn shell_vectors() {
    let mut score = Score::new("shell.json");
    let Some(all) = vectors("shell.json") else { return };
    for v in all {
        let word = v["word"].as_str().expect("word");
        // A null env is an empty one (the generator had a nil slice).
        let env: Vec<String> = v["env"].as_array().map(Vec::as_slice).unwrap_or_default().iter().map(|e| e.as_str().unwrap().to_string()).collect();
        let env = Env::from_slice(&env);
        let escape = v["escape"].as_str().and_then(|e| e.chars().next()).expect("escape");
        let mut modes = Map::new();
        let names: Vec<String> = v["modes"].as_object().expect("modes").keys().cloned().collect();
        for mode in &names {
            let l = lex(escape, mode);
            let mut r = Map::new();
            let mut pw = Map::new();
            match l.process_word(word, &env) {
                Ok((res, unmatched)) => {
                    pw.insert("result".into(), json!(res));
                    set(&unmatched, &mut pw, "unmatched");
                }
                Err(e) => {
                    pw.insert("error".into(), json!(e));
                }
            }
            r.insert("process_word".into(), Value::Object(pw));
            let mut pws = Map::new();
            match l.process_words(word, &env) {
                Ok(ws) => {
                    if !ws.is_empty() {
                        pws.insert("words".into(), json!(ws));
                    }
                }
                Err(e) => {
                    pws.insert("error".into(), json!(e));
                }
            }
            r.insert("process_words".into(), Value::Object(pws));
            if mode == "default" {
                let mut pm = Map::new();
                match l.process_word_with_matches(word, &env) {
                    Ok(res) => {
                        pm.insert("result".into(), json!(res.result));
                        set(&res.matched, &mut pm, "matched");
                        set(&res.unmatched, &mut pm, "unmatched");
                    }
                    Err(e) => {
                        pm.insert("error".into(), json!(e));
                    }
                }
                r.insert("process_word_with_matches".into(), Value::Object(pm));
            }
            modes.insert(mode.clone(), Value::Object(r));
        }
        let id = v["id"].as_str().unwrap_or("?").to_string();
        score.check(&id, &v, &json!({"modes": modes}), &["modes"]);
    }
    score.finish();
}
