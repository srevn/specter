//! What a config is refused for: each mistake in words, at the line it is written on. A line of a
//! config below that ends in `#<` is one to refuse, once for each `<`.

use specter_config::Config;
use specter_core::ConfigRefusal;
use std::iter::repeat_n;
use std::str::FromStr;

/// `toml` is refused for each of `whys` and for nothing else, in that order, one at each mark.
#[track_caller]
fn assert_refused(toml: &str, whys: &[&str]) {
    let lines: Vec<usize> = toml
        .lines()
        .zip(1..)
        .filter_map(|(text, line)| Some((text.rsplit_once('#')?.1, line)))
        .filter(|(marks, _)| marks.bytes().all(|byte| byte == b'<'))
        .flat_map(|(marks, line)| repeat_n(line, marks.len()))
        .collect();
    assert_eq!(lines.len(), whys.len(), "a `<` for each refusal:\n{toml}");
    let refusals: Vec<_> =
        lines.into_iter().zip(whys).map(|(line, why)| refusal(line, why)).collect();
    assert_eq!(Config::from_str(toml).expect_err("the config is refused"), refusals, "{toml}");
}

fn refusal(line: usize, why: &str) -> ConfigRefusal {
    ConfigRefusal { line: Some(line), why: why.to_owned() }
}

/// A block whose `keys` stand below the three it must hold.
fn block(keys: &str) -> String {
    format!(
        "[[watch]]\nname = \"a\"\npath = \"/srv\"\nactions = [{{ exec = [\"true\"] }}]\n{keys}\n"
    )
}

/// A block of `actions`, written whole: the key and its list, or a `[[watch.actions]]` for each.
fn acting(actions: &str) -> String {
    format!("[[watch]]\nname = \"a\"\npath = \"/srv\"\n{actions}\n")
}

#[test]
fn a_name_and_a_path_are_refused_for_their_text() {
    let written = |name: &str, path: &str| {
        format!("[[watch]]\nname = {name}\npath = {path}\nactions = [{{ exec = [\"true\"] }}]\n")
    };
    for (name, why) in [
        (r#""""#, "name must be a string, and not empty"),
        ("3", "name must be a string, and not empty"),
        (
            r#""a@b""#,
            "name `a@b` must not contain `@`: a dynamic watch names each of its matches \
             `<watch>@<path>`",
        ),
    ] {
        assert_refused(&written(&format!("{name} #<"), r#""/srv""#), &[why]);
        assert_refused(&written(&format!("{name} #<"), r#""/srv/*""#), &[why]);
    }
    for (path, why) in [
        (r#""""#, "path must be a string, and not empty"),
        ("3", "path must be a string, and not empty"),
        (r#""srv""#, "path `srv` must be absolute"),
        (r#""/srv/..""#, "path `/srv/..` must not contain `..`"),
        (r#""srv/*""#, "path `srv/*` must be absolute"),
        (r#""/srv/../*""#, "path `/srv/../*` must not contain `..`"),
        (
            r#""/srv/*/./x""#,
            "path `/srv/*/./x` must not contain `..`, nor `.` from its first glob on",
        ),
        (
            r#""/srv/*/""#,
            "path `/srv/*/` must not contain an empty segment from its first glob on: a `//`, or a \
             `/` at its end",
        ),
        (
            r#""/srv/**/x""#,
            "path `/srv/**/x` must not contain `**`: a glob matches within one segment",
        ),
        (
            r#""/srv/[x/y""#,
            "path `/srv/[x/y` holds `[x`, which is no glob: unclosed character class; missing ']'",
        ),
    ] {
        assert_refused(&written(r#""a""#, &format!("{path} #<")), &[why]);
    }
    // The log's, which takes a `..`.
    for (path, why) in [
        (r#""""#, "path must be a string, and not empty"),
        ("3", "path must be a string, and not empty"),
        (r#""../specter.log""#, "path `../specter.log` must be absolute"),
    ] {
        assert_refused(&format!("[log]\npath = {path} #<\n"), &[why]);
    }
}

/// A name is one block's, whatever the kind of its path, whether the file holds the block off, and
/// though the block is refused for another key: each after the first is told where the first is.
#[test]
fn a_name_that_is_taken_is_told_where() {
    let toml = r#"
        [[watch]]
        name = "a"
        path = "srv" #<
        actions = [{ exec = ["true"] }]

        [[watch]]
        path = "/srv/*"
        name = "a" #<
        actions = [{ exec = ["true"] }]

        [[watch]]
        name = "a" #<
        path = "/srv"
        enabled = false
        actions = [{ exec = ["true"] }]
    "#;
    let taken = "name `a` is taken at line 3";
    assert_refused(toml, &["path `srv` must be absolute", taken, taken]);
}

#[test]
fn a_blocks_other_keys_are_refused_each_for_its_value() {
    const DURATION: &str =
        "must be written as `500ms`, `1m 30s` or `24h`, its longest unit the hour";
    const DEPTH: &str = "must be a whole number ≥ 1, unquoted, or left out for no bound";
    const ONE_LEVEL: &str =
        "must be 1 beside `recursive = false`, which lists one level: drop one of the two";
    const EVENTS: &str = "must be a list of one class at least: leave it out for the scope's own";
    const UNREACHABLE: &str = "matches no entry: `dir` names one, `dir/**` all it holds";
    for (key, why) in [
        (r#"settle = "0ms""#, "settle `0ms` must be longer than 0"),
        ("settle = 5", &*format!("settle {DURATION}")),
        (r#"settle = "1d""#, &*format!("settle `1d` {DURATION}")),
        (r#"max_settle = "0s""#, "max_settle `0s` must be longer than 0"),
        // Under the floor of a `settle` left out.
        (
            r#"max_settle = "799ms""#,
            "max_settle `799ms` must be at least 800ms, four times its settle",
        ),
        ("max_depth = 0", &*format!("max_depth {DEPTH}")),
        ("max_depth = -1", &*format!("max_depth {DEPTH}")),
        ("max_depth = 2.5", &*format!("max_depth {DEPTH}")),
        (r#"max_depth = "2""#, &*format!("max_depth `2` {DEPTH}")),
        ("recursive = 0", "recursive must be `true` or `false`, unquoted"),
        ("hidden = 1", "hidden must be `true` or `false`, unquoted"),
        (r#"enabled = "true""#, "enabled `true` must be `true` or `false`, unquoted"),
        (r#"scope = "weekly""#, "scope `weekly` must be `subtree-root` or `per-stable-file`"),
        ("scope = 3", "scope must be `subtree-root` or `per-stable-file`"),
        ("events = []", &*format!("events {EVENTS}")),
        (r#"events = "content""#, &*format!("events `content` {EVENTS}")),
        (
            r#"include = ["[bad"]"#,
            "an include `[bad` is no glob: unclosed character class; missing ']'",
        ),
        (r#"include = ["src/"]"#, &*format!("an include `src/` {UNREACHABLE}")),
        ("include = []", "include must hold one glob at least: leave it out for every file"),
        (r#"include = "*.c""#, "include `*.c` must be a list of globs"),
        (r#"exclude = "target""#, "exclude `target` must be a list of globs"),
    ] {
        assert_refused(&block(&format!("{key} #<")), &[why]);
    }
    for (keys, whys) in [
        // One millisecond under the floor, and written before the `settle` that sets it.
        (
            r#"max_settle = "399ms" #<
               settle = "100ms""#,
            ["max_settle `399ms` must be at least 400ms, four times its settle"].as_slice(),
        ),
        // No floor is known where `settle` is refused, so a `max_settle` stands by itself.
        (
            r#"settle = "5x" #<
               max_settle = "1ms""#,
            &[&*format!("settle `5x` {DURATION}")],
        ),
        (
            "max_depth = 2 #<
             recursive = false",
            &[&*format!("max_depth {ONE_LEVEL}")],
        ),
        // Nor is it known whether a `max_depth` beside a refused `recursive` contradicts it.
        (
            "recursive = 0 #<
             max_depth = 2",
            &["recursive must be `true` or `false`, unquoted"],
        ),
        (
            r#"events = [
                 "strucutre", #<
                 "content",
                 3, #<
                 " content", #<
                 "Content", #<
                 "content", #<
                 "content", #<
               ]"#,
            &[
                "an event class `strucutre` must be `structure`, `content` or `metadata`",
                "an event class must be `structure`, `content` or `metadata`",
                "an event class ` content` must be `structure`, `content` or `metadata`",
                "an event class `Content` must be `structure`, `content` or `metadata`",
                "an event class `content` is named twice",
                "an event class `content` is named twice",
            ],
        ),
        // A glob is judged by each segment, and not by its two ends alone.
        (
            r#"exclude = [
                 "ok/**",
                 "target/", #<
                 "/target", #<
                 "./target", #<
                 "a//b", #<
                 "src/../old", #<
                 "", #<
                 3, #<
               ]"#,
            &[
                &*format!("an exclude `target/` {UNREACHABLE}"),
                &*format!("an exclude `/target` {UNREACHABLE}"),
                &*format!("an exclude `./target` {UNREACHABLE}"),
                &*format!("an exclude `a//b` {UNREACHABLE}"),
                &*format!("an exclude `src/../old` {UNREACHABLE}"),
                "an exclude must be a string, and not empty",
                "an exclude must be a string, and not empty",
            ],
        ),
        // A text of several lines is known by its line alone.
        (
            r#"include = [""" #<
               [bad"""]"#,
            &["an include is no glob: unclosed character class; missing ']'"],
        ),
    ] {
        assert_refused(&block(keys), whys);
    }
}

#[test]
fn an_action_is_refused_for_its_shape_and_each_value_for_its_own() {
    const LIST: &str = "must be a list of tables: `[{ … }]`, or a `[[…]]` for each";
    const ARGV: &str = "must be a list of one argument at least";
    const PIPE: &str = "must be a list of two stages at least: one alone is an `exec`";
    const NONE: &str = "an action must set `exec`, `pipe`, or `when` and `then`";
    const HALF: &str = "an action must set both `when` and `then`";
    const TWO: &str = "an action must set one alone of `exec`, `pipe`, and `when` with `then`";
    const IDLE: &str = "an action must run something: neither its `then` nor its `else` does";
    const TIMEOUT: &str =
        "timeout `5s` must stand beside an `exec`: a `when` and a pipe's stage each set their own";
    for (actions, why) in [
        ("actions = [] #<", "actions must hold one action at least"),
        (r#"actions = "make" #<"#, &*format!("actions `make` {LIST}")),
        (
            r#"[watch.actions] #<
               exec = ["a"]"#,
            &*format!("actions {LIST}"),
        ),
        (
            r#"actions = [
                 "make", #<
               ]"#,
            "an action `make` must be a table",
        ),
        (
            r#"actions = [
                 { exec = ["a"] },
                 {}, #<
               ]"#,
            NONE,
        ),
        (
            r#"[[watch.actions]] #<
               when = { exec = ["a"] }"#,
            HALF,
        ),
        (
            r#"[[watch.actions]] #<
               then = [{ exec = ["a"] }]"#,
            HALF,
        ),
        (
            r#"[[watch.actions]] #<
               else = [{ exec = ["a"] }]"#,
            HALF,
        ),
        (
            r#"[[watch.actions]] #<
               exec = ["a"]
               pipe = [{ exec = ["b"] }, { exec = ["c"] }]"#,
            TWO,
        ),
        (
            r#"[[watch.actions]] #<
               exec = ["a"]
               else = [{ exec = ["b"] }]"#,
            TWO,
        ),
        (
            r#"[[watch.actions]] #<
               when = { exec = ["a"] }
               then = []"#,
            IDLE,
        ),
        (
            r#"[[watch.actions]] #<
               when = { exec = ["a"] }
               then = []
               else = []"#,
            IDLE,
        ),
        (
            r#"[[watch.actions]]
               when = 3 #<
               then = [{ exec = ["a"] }]"#,
            "when must be a table",
        ),
        (
            r#"[[watch.actions]]
               when = { exec = ["a"] }
               then = 3 #<"#,
            &*format!("then {LIST}"),
        ),
        (
            r#"[[watch.actions]]
               when = { exec = ["a"] }
               then = []
               else = "make" #<"#,
            &*format!("else `make` {LIST}"),
        ),
        (
            r#"[[watch.actions]]
               when = { exec = ["a"] }
               then = [{ exec = ["b"] }]
               timeout = "5s" #<"#,
            TIMEOUT,
        ),
        (
            r#"[[watch.actions]]
               pipe = [{ exec = ["a"] }, { exec = ["b"] }]
               timeout = "5s" #<"#,
            TIMEOUT,
        ),
        ("actions = [{ pipe = [] }] #<", &*format!("pipe {PIPE}")),
        (r#"actions = [{ pipe = [{ exec = ["a"] }] }] #<"#, &*format!("pipe {PIPE}")),
        (r#"actions = [{ pipe = "a | b" }] #<"#, &*format!("pipe `a | b` {PIPE}")),
        (
            r#"actions = [{ pipe = [
                 { exec = ["a"] },
                 "b", #<
               ] }]"#,
            "a stage `b` must be a table",
        ),
        ("actions = [{ exec = [] }] #<", &*format!("exec {ARGV}")),
        (r#"actions = [{ exec = "make" }] #<"#, &*format!("exec `make` {ARGV}")),
        (
            r#"actions = [{ exec = ["a"], timeout = "0s" }] #<"#,
            "timeout `0s` must be longer than 0",
        ),
    ] {
        assert_refused(&acting(actions), &[why]);
    }
}

/// An argument is refused for what core's grammar says of it, and told with its text; one written
/// over several lines, where it begins and by its placeholder alone.
#[test]
fn an_argument_is_refused_for_the_placeholder_it_holds() {
    for (argument, why) in [
        (r#""""#, "an argument must be a string, and not empty"),
        ("5", "an argument must be a string, and not empty"),
        (
            r#""--in=${specter.paht}""#,
            "an argument `--in=${specter.paht}` holds an unknown placeholder `${specter.paht}`",
        ),
        (
            r#""${specter.path""#,
            "an argument `${specter.path` holds an unterminated placeholder `${specter.path` \
             (missing `}`)",
        ),
        (
            r#""${env.}""#,
            "an argument `${env.}` holds a placeholder with no name (expected \
             `${specter.<name>}` or `${env.<name>}`)",
        ),
        (
            r#""${specter.PATH}""#,
            "an argument `${specter.PATH}` holds an invalid character `P` in `${specter.PATH}` \
             (expected `[a-z0-9_]`)",
        ),
        (
            r#""${env.1HOME}""#,
            "an argument `${env.1HOME}` holds an invalid character `1` in `${env.1HOME}` (expected \
             `[A-Za-z_][A-Za-z0-9_]*`)",
        ),
        (
            r#""${env.X:-${env.Y}}""#,
            "an argument `${env.X:-${env.Y}}` holds an invalid character `$` in the default \
             `${env.Y` (a default is a literal: no `$`, `{` or control character)",
        ),
        (
            r#""${env.X:-a\tb}""#,
            "an argument `${env.X:-a\tb}` holds an invalid character `\\t` in the default \
             `a\\tb` (a default is a literal: no `$`, `{` or control character)",
        ),
        (
            r#""${env.X:-a:-b}""#,
            "an argument `${env.X:-a:-b}` holds a second `:-` in the default `a:-b` \
             (a default is a literal: no `:-`)",
        ),
    ] {
        let exec = format!("[\n\"cp\",\n{argument}, #<\n]");
        assert_refused(&acting(&format!("actions = [{{ exec = {exec} }}]")), &[why]);
    }
    for (line, why) in [
        ("cp ${specter.paht} /srv", "an argument holds an unknown placeholder `${specter.paht}`"),
        // The next line's `}` is another's.
        (
            "cp ${specter.path /srv",
            "an argument holds an unterminated placeholder `${specter.path /srv` (missing `}`)",
        ),
    ] {
        let script = format!("\"\"\" #<\nmake\n{line}\nls ${{HOME}}\n\"\"\"");
        let exec = format!("[\"sh\", \"-c\", {script}]");
        assert_refused(&acting(&format!("actions = [{{ exec = {exec} }}]")), &[why]);
    }
}

/// What is wrong inside an action is told with what is wrong of its shape, the shape first, though
/// all of it stands on one line.
#[test]
fn an_action_of_the_wrong_shape_is_told_of_what_it_holds_too() {
    let actions = r#"actions = [
        { exec = [""], pipe = [{ exec = ["${specter.nope}"] }, { exec = ["b"] }] }, #<<<
        { when = { exec = [], timeout = "0s" } }, #<<<
        { else = [{ exec = ["a"], pipe = [] }] }, #<<<
        { timeout = "0s" }, #<<
        { pipe = [{ exec = [], timeout = "5x" }] }, #<<
    ]"#;
    assert_refused(
        &acting(actions),
        &[
            "an action must set one alone of `exec`, `pipe`, and `when` with `then`",
            "an argument must be a string, and not empty",
            "an argument `${specter.nope}` holds an unknown placeholder `${specter.nope}`",
            "an action must set both `when` and `then`",
            "exec must be a list of one argument at least",
            "timeout `0s` must be longer than 0",
            "an action must set both `when` and `then`",
            "an action must set one alone of `exec`, `pipe`, and `when` with `then`",
            "pipe must be a list of two stages at least: one alone is an `exec`",
            "an action must set `exec`, `pipe`, or `when` and `then`",
            "timeout `0s` must stand beside an `exec`: a `when` and a pipe's stage each set \
             their own",
            // The stage is told, and that it stands alone once it is right.
            "exec must be a list of one argument at least",
            "timeout `5x` must be written as `500ms`, `1m 30s` or `24h`, its longest unit the hour",
        ],
    );
}

/// An argument two conditionals down is told at its own line, written inline and as tables alike,
/// and so is each of a list's.
#[test]
fn a_nested_action_is_refused_at_its_own_line() {
    const EMPTY: &str = "an argument must be a string, and not empty";
    for actions in [
        r#"actions = [
            { when = { exec = ["a"] }, then = [
                { when = { exec = [""] }, then = [ #<
                    { exec = ["ok"] },
                    { exec = ["", ""] }, #<<
                ], else = [
                    { exec = [""] }, #<
                ] },
            ] },
        ]"#,
        r#"
            [[watch.actions]]
            when.exec = ["a"]
            [[watch.actions.then]]
            [watch.actions.then.when]
            exec = [""] #<
            [[watch.actions.then.then]]
            exec = ["ok"]
            [[watch.actions.then.then]]
            exec = ["", ""] #<<
            [[watch.actions.then.else]]
            exec = [""] #<
        "#,
    ] {
        assert_refused(&acting(actions), &[EMPTY; 4]);
    }
}

/// A key no table takes is refused at its own line, by the keys its table does; one a table must
/// have and lacks, where the table begins. So a block's key written below its `[[watch.actions]]`
/// is told that it is an action's there.
#[test]
fn a_key_unknown_and_a_key_left_out_are_told_what_the_table_takes() {
    const ACTION: &str = "an action takes `exec`, `timeout`, `pipe`, `when`, `then`, `else`";
    for (toml, whys) in [
        (
            "watches = [] #<".to_owned(),
            ["unknown key `watches`: a config takes `log`, `watch`"].as_slice(),
        ),
        ("log = 3 #<\n".to_owned() + &block(""), &["log must be a table"]),
        ("[log]\nfile = \"/x\" #<".to_owned(), &["unknown key `file`: log takes `level`, `path`"]),
        (
            "[watch] #<\nname = \"a\"".to_owned(),
            &["watch must be a block of its own, under `[[watch]]`"],
        ),
        ("watch = [\n3, #<\n]".to_owned(), &["a `[[watch]]` must be a table"]),
        (
            block("setle = \"1s\" #<") + "[[watch]] #<<<",
            &[
                "unknown key `setle`: a `[[watch]]` takes `name`, `path`, `settle`, `max_settle`, \
                 `actions`, `enabled`, `scope`, `events`, `include`, `exclude`, `hidden`, \
                 `recursive`, `max_depth`",
                "a `[[watch]]` must set `name`",
                "a `[[watch]]` must set `path`",
                "a `[[watch]]` must set `actions`",
            ],
        ),
        (
            acting(
                r#"[[watch.actions]]
                   exec = ["a"]
                   settle = "1s" #<"#,
            ),
            &[&*format!("unknown key `settle`: {ACTION}")],
        ),
        (
            acting(
                r#"actions = [
                     { exce = ["a"] }, #<<
                   ]"#,
            ),
            &[
                "an action must set `exec`, `pipe`, or `when` and `then`",
                &*format!("unknown key `exce`: {ACTION}"),
            ],
        ),
        (
            acting(
                r#"[[watch.actions]]
                   then = [{ exec = ["a"] }]
                   [watch.actions.when] #<
                   timeout = "5s"
                   pipe = [] #<"#,
            ),
            &["when must set `exec`", "unknown key `pipe`: when takes `exec`, `timeout`"],
        ),
        (
            acting(
                r#"actions = [{ pipe = [
                     { exec = ["a"] },
                     { when = {} }, #<<
                   ] }]"#,
            ),
            &["a stage must set `exec`", "unknown key `when`: a stage takes `exec`, `timeout`"],
        ),
    ] {
        assert_refused(&toml, whys);
    }
}

/// Each key of a file, given in turn a value of a type it never takes, is refused at its line and
/// alone: no key of its table is called unknown for one refused before it was asked for.
#[test]
fn a_key_refused_leaves_the_others_known() {
    const WHOLE: &str = r#"[log]
level = "info"
path = "/var/log/specter.log"
[[watch]]
name = "a"
path = "/srv"
enabled = true
settle = "1s"
max_settle = "1h"
scope = "subtree-root"
events = ["content"]
include = ["*.c"]
exclude = ["x"]
hidden = true
recursive = true
max_depth = 5
[[watch.actions]]
exec = ["a"]
timeout = "1s"
[[watch.actions]]
pipe = [{ exec = ["a"] }, { exec = ["b"] }]
[[watch.actions]]
then = [{ exec = ["a"] }]
else = [{ exec = ["a"] }]
[watch.actions.when]
exec = ["a"]
timeout = "1s"
"#;
    Config::from_str(WHOLE).expect("a valid config");
    let lines: Vec<&str> = WHOLE.lines().collect();
    for (index, text) in lines.iter().enumerate() {
        // A header holds no value to replace.
        let Some((key, _)) = text.split_once(" = ") else { continue };
        let float = format!("{key} = 0.5");
        let mut lines = lines.clone();
        lines[index] = &float;
        let refusals = Config::from_str(&lines.join("\n")).expect_err("no key takes a float");
        let [ConfigRefusal { line, why }] = &refusals[..] else {
            panic!("`{key}` alone is refused: {refusals:?}");
        };
        assert_eq!(*line, Some(index + 1), "{key}");
        assert!(why.starts_with(&format!("{key} must be ")), "{why}");
    }
}

/// Every mistake of a file is told, in its order: a `[log]` below the blocks, a key of no table's
/// and a value of another type among the rest, and a block the file holds off, read whole.
#[test]
fn a_files_mistakes_are_told_together_in_its_order() {
    let toml = r#"
        [[watch]]
        settle = "5x" #<
        name = "" #<
        path = "srv" #<
        actions = [] #<
        hidden = 3 #<

        [[watch]]
        name = "off"
        path = "/srv"
        enabled = false
        scope = "weekly" #<
        actions = [{ exec = ["", "${specter.nope}"], timout = "1s" }] #<<<

        [log]
        level = "loud" #<
        path = "specter.log" #<
        file = "specter.log" #<
    "#;
    assert_refused(
        toml,
        &[
            "settle `5x` must be written as `500ms`, `1m 30s` or `24h`, its longest unit the hour",
            "name must be a string, and not empty",
            "path `srv` must be absolute",
            "actions must hold one action at least",
            "hidden must be `true` or `false`, unquoted",
            "scope `weekly` must be `subtree-root` or `per-stable-file`",
            "an argument must be a string, and not empty",
            "an argument `${specter.nope}` holds an unknown placeholder `${specter.nope}`",
            "unknown key `timout`: an action takes `exec`, `timeout`, `pipe`, `when`, `then`, \
             `else`",
            "level `loud` must be `trace`, `debug`, `info`, `warn` or `error`",
            "path `specter.log` must be absolute",
            "unknown key `file`: log takes `level`, `path`",
        ],
    );
}

/// A text that is no TOML is refused for the first thing toml meets, alone, in its words and at its
/// line: one that ends too soon, at its last line, with a newline there or without. A line that ends
/// in CRLF is one, as an editor counts it.
#[test]
fn a_text_that_is_no_toml_is_refused_for_the_first_thing_toml_meets() {
    for (toml, why) in [
        (block("hidden = true\nhidden = true #<\nscope = \"weekly\""), "duplicate key"),
        (block("scope = \"weekly\"\npattern = \"*.c #<"), "invalid basic string, expected `\"`"),
        (
            block("scope = \"weekly\"\npattern = \"\"\"\n*.c #<"),
            "invalid multi-line basic string, expected `\"`",
        ),
        (acting("actions = [\n{ exec = [\"a\"] } #<"), "unclosed array, expected `]`"),
        ("actions = [{ exec = [\"a\"] } #<".to_owned(), "unclosed array, expected `]`"),
    ] {
        assert_refused(&toml, &[why]);
        assert_refused(&toml.replace('\n', "\r\n"), &[why]);
    }
}

/// Conditionals nest as deep as toml reads a file, and no deeper: the validators go down one with
/// each, on a stack that holds the deepest there is, and have no bound of their own.
#[test]
fn conditionals_nest_as_deep_as_toml_reads() {
    // `tables` conditionals, each under a header in the `then` of the one before, and `inline` more
    // in the last one's.
    let nested = |tables: usize, inline: usize| {
        const WHEN: &str = r#"when = { exec = ["a"] }"#;
        let headers: Vec<_> = (0..tables)
            .map(|depth| format!("[[watch.actions{}]]\n{WHEN}\n", ".then".repeat(depth)))
            .collect();
        let action = (0..inline).fold(r#"{ exec = ["a"] }"#.to_owned(), |then, _| {
            format!("{{ {WHEN}, then = [{then}] }}")
        });
        let key = if tables == 0 { "actions" } else { "then" };
        acting(&format!("{}{key} = [{action}]", headers.concat()))
    };
    Config::from_str(&nested(79, 38)).expect("the deepest file toml reads");
    let refused = |toml: &str| Config::from_str(toml).expect_err("toml reads no deeper");
    let brackets = refusal(4, "cannot recurse further; max recursion depth met");
    assert_eq!(refused(&nested(0, 39)), [brackets]);
    // toml gives no place for a header it finds too long.
    assert_eq!(refused(&nested(80, 0)), [refusal(1, "recursion limit")]);
}
