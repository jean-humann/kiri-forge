//! RUN `--mount` and `--device` as the converter parses them, with an
//! expander: the golden vectors only hold the parse without one. Cases
//! follow upstream's `commands_rundevice_test.go` and the rules in
//! `commands_runmount.go`.
//!
//! Notice: the nine `--device` inputs of `devices` are copied, in order, from
//! BuildKit `frontend/dockerfile/instructions/commands_rundevice_test.go`.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Test material from other projects".

use kiri_forge::dockerfile::instructions::{parse_device, parse_mount, Device, Mount, MountType, ShareMode};

fn expand(word: &str) -> Result<String, String> {
    Ok(word.replace("$DIR", "/cache").replace("$ID", "pkg"))
}

fn mount(spec: &str) -> Result<Mount, String> {
    let mut x = expand;
    parse_mount(spec, Some(&mut x))
}

#[test]
fn devices() {
    let ok = |s: &str, name: &str, required: bool| {
        assert_eq!(parse_device(s), Ok(Device { name: name.into(), required }), "{s}");
    };
    ok("vendor1.com/device=foo", "vendor1.com/device=foo", false);
    ok("vendor1.com/device", "vendor1.com/device", false);
    ok("vendor1.com/device=foo,required", "vendor1.com/device=foo", true);
    ok("vendor1.com/device=foo,required=true", "vendor1.com/device=foo", true);
    ok("vendor1.com/device=foo,required=false", "vendor1.com/device=foo", false);
    ok("name=vendor1.com/device=foo", "vendor1.com/device=foo", false);
    ok("name=vendor1.com/device=foo,required", "vendor1.com/device=foo", true);
    assert_eq!(
        parse_device("vendor1.com/device=foo,name=vendor2.com/device=bar"),
        Err("device name already set to vendor1.com/device=foo".into())
    );
}

#[test]
fn mounts_with_expansion() {
    let m = mount("type=cache,target=$DIR,id=$ID,sharing=locked,mode=0755,uid=1000").unwrap();
    assert_eq!(m.mount_type, MountType::Cache);
    assert_eq!(m.target, "/cache");
    assert_eq!(m.cache_id, "pkg");
    assert_eq!(m.cache_sharing, Some(ShareMode::Locked));
    assert_eq!(m.mode, Some(0o755));
    assert_eq!(m.uid, Some(1000));
    // A cache is writable unless asked otherwise; a bind is read-only.
    assert!(!m.read_only);
    assert!(mount("target=/x").unwrap().read_only);
    assert!(!mount("type=bind,target=/x,rw").unwrap().read_only);

    let t = mount("type=tmpfs,target=/t,size=1g").unwrap();
    assert_eq!(t.size_limit, 1 << 30);

    let s = mount("type=secret,id=tok,required,env=TOKEN").unwrap();
    assert!(s.required && s.read_only);
    assert_eq!(s.env.as_deref(), Some("TOKEN"));
}

#[test]
fn mount_errors() {
    let err = |spec: &str| mount(spec).unwrap_err();
    assert_eq!(err("type=secret"), "invalid secret mount. one of source, target required");
    assert_eq!(err("type=bind,target=/x,mode=0644"), "mode not allowed for \"bind\" type mounts");
    assert_eq!(err("type=bind,target=/x,required"), "unexpected key 'required' for mount type 'bind'");
    assert_eq!(err("type=cachee,target=/x"), "unsupported mount type \"cachee\" (did you mean cache?)");
    assert_eq!(err("type=cache,target=/x,sharing=bad"), "unsupported sharing value \"bad\"");
    assert_eq!(err("target=/x,targte=/y"), "unexpected key 'targte' in 'targte=/y' (did you mean target?)");
    assert_eq!(err("type=tmpfs,target=/t,size=lots"), "invalid value for size: lots");
    assert_eq!(err("type=bind,target=/x,sharing=shared"), "invalid cache sharing set for bind mount");
    assert_eq!(err("target=\"/x"), "failed to parse csv mounts: parse error on line 1, column 8: bare \" in non-quoted-field");
    // Without an expander a variable in `from` is refused, the rest waits.
    assert_eq!(
        parse_mount("from=$X,target=/x", None).unwrap_err(),
        "'from' doesn't support variable expansion, define alias stage instead"
    );
}
