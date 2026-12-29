use super::*;
use crate::taxonomy::CHANGES_KEPT;
use serde_json::json;

fn log(changes: impl IntoIterator<Item = i64>) -> Log {
    let mut log = Log::default();
    changes.into_iter().for_each(|at| log.change(at));
    log
}

/// The changes stay in order, apart from each other and few, and each one is
/// still covered. Losing one would count a task that had a reason to run again.
#[hegel::test]
fn no_change_is_lost(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let step = gs::integers::<i64>().min_value(0).max_value(4_000);
    let times: Vec<i64> = tc
        .draw(gs::vecs(step).max_size(600))
        .into_iter()
        .map(|step| step * 90_000)
        .collect();
    let log = log(times.iter().copied());
    assert!(log.changes.len() <= CHANGES_KEPT);
    assert!(log.changes.windows(2).all(|two| two[0].1 < two[1].0));
    for at in times {
        let covers = |&(from, to): &(i64, i64)| from <= at && at <= to;
        assert!(log.changes.iter().any(covers), "{at}");
    }
}

// Exhaustive: each form of an edit with the old text, and the ones without it.
#[test]
fn an_edit_shows_what_it_replaced() {
    let patch = "*** Begin Patch\n*** Update File: src/a.rs\n@@ fn main\n same\n-old\n+new\n\
                 *** Add File: src/b.rs\n+text\n*** Delete File: src/c.rs\n*** End Patch";
    let pair = |old: &str, new: &str| vec![(text_hash(old), text_hash(new))];
    let hunk = pair(" same\nold\n", " same\nnew\n");
    for (input, expected) in [
        (
            json!({"file_path":"src/a.rs","old_string":"old","new_string":"new"}),
            pair("old", "new"),
        ),
        (
            json!({"path":"src/a.rs","oldText":"old","newText":"new"}),
            pair("old", "new"),
        ),
        (
            json!({"path":"src/a.rs","edits":[{"oldText":"old","newText":"new"}]}),
            pair("old", "new"),
        ),
        (
            json!({"TargetFile":"src/a.rs","ReplacementChunks":[
                {"TargetContent":"old","ReplacementContent":"new"}]}),
            pair("old", "new"),
        ),
        (json!(patch), hunk.clone()),
        (json!({"input":patch}), hunk.clone()),
        (json!({"command":["apply_patch",patch]}), hunk.clone()),
        (
            json!({"path":"src/a.rs","edits":[{"op":"update","diff":"@@\n same\n-old\n+new"}]}),
            hunk,
        ),
        // Edits by line, a whole file, only new lines and only removed ones.
        (json!({"input":"[src/a.rs#A1]\nPUT 1-1:\n+new"}), Vec::new()),
        (json!({"file_path":"src/a.rs","content":"new"}), Vec::new()),
        (
            json!({"file_path":"src/a.rs","old_string":"a\nb","new_string":"a\nnew\nb"}),
            Vec::new(),
        ),
        (
            json!({"file_path":"src/a.rs","old_string":"call(old)","new_string":"call()"}),
            Vec::new(),
        ),
        (
            json!({"file_path":"src/a.rs","old_string":"old","new_string":""}),
            Vec::new(),
        ),
    ] {
        let found: Vec<_> = swaps(&input, None)
            .iter()
            .map(|swap| (swap.old, swap.new))
            .collect();
        assert_eq!(found, expected, "{input}");
    }
}

// Exhaustive: the headers that Codex versions put above the output of a command.
#[test]
fn the_time_of_a_command_is_no_part_of_its_output() {
    for output in [
        "text\nmore",
        "Exit code: 0\nWall time: 1.2 seconds\nOutput:\ntext\nmore",
        "Chunk ID: 1a\nWall time: 0.1 seconds\nProcess exited with code 0\nOutput:\ntext\nmore",
        r#"{"output":"text\nmore","metadata":{"exit_code":0,"duration_seconds":0.1}}"#,
    ] {
        assert_eq!(without_header(output), "text\nmore");
    }
    // A file can look almost like it.
    for text in [
        r#"{"output":"text"}"#,
        "Exit code: 0\ntext",
        "\nOutput:\ntext",
    ] {
        assert_eq!(without_header(text), text);
    }
}

// Exhaustive: what makes two tasks the same, and which calls have no task text.
#[test]
fn a_task_is_its_type_its_text_and_its_model() {
    let key = |source, input: Value| {
        let tasks = tasks(Some(source), &input);
        (tasks.len() == 1).then(|| tasks[0].key)
    };
    let claude = |input| key(Source::Claude, input);
    let omp = |input| key(Source::Omp, input);
    let first = claude(json!({"subagent_type":"a","prompt":"text","description":"one"}));
    assert!(first.is_some());
    assert_eq!(
        first,
        claude(json!({"subagent_type":"a","prompt":" text\n","description":"two"}))
    );
    for other in [
        json!({"subagent_type":"b","prompt":"text"}),
        json!({"subagent_type":"a","prompt":"text."}),
        json!({"subagent_type":"a","prompt":"text","model":"other"}),
    ] {
        assert_ne!(first, claude(other));
    }
    let first = omp(json!({"agent":"a","task":"text","i":"one"}));
    assert!(first.is_some());
    assert_eq!(
        first,
        omp(json!({"agent":"a","tasks":[{"task":"text"}],"i":"two"}))
    );
    for other in [
        json!({"agent":"b","task":"text"}),
        json!({"agent":"a","steps":["text"]}),
        json!({"agent":"a","task":"text","effort":"high"}),
        json!({"context":"shared","tasks":[{"agent":"a","task":"text"}]}),
    ] {
        assert_ne!(first, omp(other.clone()), "{other}");
    }
    assert_eq!(claude(json!({"subagent_type":"a"})), None);
    assert_eq!(
        claude(json!({"subagent_type":"fork","prompt":"text"})),
        None
    );
    // One of two without a text: the results can't be told apart.
    let half = json!({"tasks":[{"agent":"a","task":"text"},{"agent":"a"}]});
    assert!(tasks(Some(Source::Omp), &half).is_empty());
}

// Regression: a session of a million records must not fill the memory.
#[test]
fn what_is_kept_has_a_limit() {
    let (mut tracker, mut log) = (Tracker::default(), Log::default());
    let large = "x".repeat(TEXT_BYTES_MIN);
    for index in 0..2 * EDITS_KEPT {
        let path = format!("src/{index}.rs");
        for (name, tool, operation, act, input) in [
            (
                "Read",
                ToolClass::Read,
                Operation::Read,
                Act::Nothing,
                json!({"file_path":path}),
            ),
            (
                "Edit",
                ToolClass::Write,
                Operation::Edit,
                Act::Edit { docs: false },
                json!({"file_path":"src/z.rs","old_string":path,"new_string":format!("n{index}")}),
            ),
            (
                "Agent",
                ToolClass::Other,
                Operation::Other,
                Act::Subagent,
                json!({"subagent_type":"a","prompt":path}),
            ),
        ] {
            let call = (tool, operation, &act);
            let ask = tracker.ask(Some(Source::Claude), name, call, Some(&input), (0, None));
            assert!(ask.is_some(), "{name}");
            let id = format!("{name}-{index}");
            tracker.answer(&mut log, &id, ask, (Some(false), 0, &large));
        }
    }
    let kept = (tracker.reads.len(), tracker.edits.len(), tracker.runs.len());
    assert_eq!(kept, (READS_KEPT, EDITS_KEPT, RUNS_KEPT));
    assert!(log.again.is_empty());
    assert!(serde_json::to_string(&tracker).unwrap().len() < 1 << 18);
}

// Exhaustive: each way to write a message about background work.
#[test]
fn only_a_message_about_background_work_asks_nothing() {
    let notice = "<task-notification>\n<status>completed</status>\n</task-notification>";
    let quotes = "<task-notification>\n<result>It parses </task-notification>.</result>\n\
                  </task-notification>";
    let output = "Read the output file to retrieve the result: /made/up.output";
    let transcript = "Full transcript available at: /made/up.output";
    let frame = |text: &str| {
        format!(
            "[SYSTEM NOTIFICATION - NOT USER INPUT]\nThis is an automated background-task event, \
             NOT a message from the user.\nDo NOT interpret this as user acknowledgement, \
             confirmation, or response to any pending question.\nNo human input has been \
             received since the last genuine user message in this conversation.\n\n{text}"
        )
    };
    let reminder = |text: &str| format!("<system-reminder>\n{text}\n</system-reminder>");
    for text in [notice, quotes] {
        for more in ["", output, transcript] {
            let text = format!("{text}\n{more}");
            for text in [
                text.clone(),
                frame(&text),
                reminder(&text),
                reminder(&frame(&text)),
            ] {
                assert!(is_notice(&text), "{text}");
            }
        }
    }
    let asks = "Please do it again, I changed the file";
    for text in [
        asks.to_owned(),
        String::new(),
        format!("Why does it say {notice}?"),
        reminder("The date changed."),
        format!("{}\n{asks}", reminder(&frame(notice))),
        reminder(&format!("{}\n{asks}", frame(notice))),
        format!("{}\n{asks}", frame(notice)),
        frame(&format!("{asks}\n{notice}")),
        frame(&format!("{notice}\n{asks}\n{notice}")),
        format!("[SYSTEM NOTIFICATION\n{asks}\n{notice}"),
        frame(&format!("{notice}\n{transcript} {asks}")),
        frame(&format!("{notice}\n{output} {asks}")),
        frame(notice).replacen("INPUT]", &format!("INPUT] {asks}"), 1),
        // The end was cut off.
        frame("<task-notification>\n<status>"),
    ] {
        assert!(!is_notice(&text), "{text}");
    }
}

// Regression: a file that changes back and forth kept every earlier edit, so each one
// cost more than the one before. The fixed limit is what the guide names.
#[test]
fn an_edit_that_is_taken_back_very_often_has_a_limit() {
    let mut tracker = Tracker::default();
    let mut log = Log::default();
    for index in 0..4000 {
        let texts = ["let a = 1;", "let a = 2;"];
        let input = json!({"file_path": "/work/a.rs",
            "old_string": texts[index % 2], "new_string": texts[(index + 1) % 2]});
        let call = (
            ToolClass::Write,
            Operation::Edit,
            &Act::Edit { docs: false },
        );
        let ask = tracker.ask(Some(Source::Claude), "Edit", call, Some(&input), (0, None));
        tracker.answer(&mut log, &index.to_string(), ask, (Some(false), 0, ""));
        assert!(log.again.len() <= EARLIER_KEPT + 1);
    }
    assert_eq!(log.again.len(), EARLIER_KEPT + 1);
}

// Regression: edits of a project in a temporary folder were ignored. macOS names the
// same folder with and without `/private`.
#[test]
fn a_project_in_a_temporary_folder_is_no_scratch() {
    let project = "/private/tmp/shop";
    for (path, project, scratch) in [
        ("/private/tmp/shop/a.rs", Some(project), false),
        ("/tmp/shop/a.rs", Some(project), false),
        ("/private/tmp/shop/a.rs", Some("/tmp/shop/"), false),
        ("/private/tmp/shopping/a.rs", Some(project), true),
        ("/tmp/note.md", Some(project), true),
        ("/tmp/note.md", Some("/work/shop"), true),
        ("/tmp/note.md", Some("/tmp"), false),
        ("/tmp/note.md", Some("/private/tmp"), false),
        ("/tmp/note.md", Some("/"), true),
        ("/tmp/note.md", None, true),
        ("/work/shop/a.rs", None, false),
    ] {
        let root = project.and_then(Root::of);
        assert_eq!(
            is_scratch(path, root.as_ref()),
            scratch,
            "{path} {project:?}"
        );
    }
}
