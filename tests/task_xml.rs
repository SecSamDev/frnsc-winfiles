use frnsc_winfiles::tasks::{TaskAction, TaskFile, parse_task_xml};

const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-01T08:00:00</Date>
    <Author>HOST\user</Author>
    <URI>\Updater</URI>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Repetition><Interval>PT5M</Interval></Repetition>
      <StartBoundary>2025-01-01T08:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <LogonTrigger />
  </Triggers>
  <Settings><Enabled>true</Enabled><Hidden>false</Hidden></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-File "C:\x.ps1"</Arguments>
    </Exec>
  </Actions>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
</Task>"#;

fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
    let mut out = if big_endian {
        vec![0xFE, 0xFF]
    } else {
        vec![0xFF, 0xFE]
    };
    for unit in text.encode_utf16() {
        out.extend(if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

fn parse(text: &str) -> TaskFile {
    parse_task_xml(text.as_bytes()).unwrap()
}

#[test]
fn reads_utf16le_utf16be_and_utf8() {
    let expected = TaskFile {
        author: Some(r"HOST\user".into()),
        date: Some("2025-01-01T08:00:00".into()),
        user: Some("S-1-5-18".into()),
        run_level: Some("HighestAvailable".into()),
        enabled: true,
        hidden: false,
        triggers: vec![
            "TimeTrigger start=2025-01-01T08:00:00 every=PT5M".into(),
            "LogonTrigger".into(),
        ],
        actions: vec![TaskAction::Exec {
            command: "powershell.exe".into(),
            arguments: Some(r#"-File "C:\x.ps1""#.into()),
            working_dir: None,
        }],
    };
    assert_eq!(parse(SAMPLE), expected);
    let no_bom: Vec<u8> = utf16(SAMPLE, false)[2..].to_vec();
    for bytes in [utf16(SAMPLE, false), utf16(SAMPLE, true), no_bom] {
        assert_eq!(parse_task_xml(&bytes).unwrap(), expected);
    }
    assert_eq!(
        expected.actions[0].text(),
        r#"powershell.exe -File "C:\x.ps1""#
    );
}

#[test]
fn settings_enabled_is_not_a_trigger_enabled() {
    let task = parse(&SAMPLE.replace(
        "<Settings><Enabled>true</Enabled><Hidden>false",
        "<Settings><Enabled>false</Enabled><Hidden>true",
    ));
    assert!(!task.enabled);
    assert!(task.hidden);
    let off_trigger =
        "<Task><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers></Task>";
    assert!(parse(off_trigger).enabled);
    let task = parse("<Task><Actions/></Task>");
    assert!(task.enabled && !task.hidden);
}

#[test]
fn namespace_prefixes_and_unknown_elements_are_tolerated() {
    let task = parse(
        r#"<t:Task xmlns:t="urn:x"><t:Unknown><t:Command>no</t:Command></t:Unknown>
           <t:Actions><t:Exec><t:Command>a.exe</t:Command><t:New>x</t:New></t:Exec></t:Actions></t:Task>"#,
    );
    assert_eq!(task.actions.len(), 1);
    assert_eq!(task.actions[0].text(), "a.exe");
}

#[test]
fn com_handler_entities_cdata_and_other_actions() {
    let task = parse(
        r#"<Task><Actions>
           <Exec><Command>cmd.exe</Command><Arguments>/c a &amp;&amp; b &#x41;</Arguments></Exec>
           <ComHandler><ClassId>{58fb76b9-ac85-4e55-ac04-427593b1d060}</ClassId><Data><![CDATA[x<y]]></Data></ComHandler>
           <SendEmail><Server>s</Server></SendEmail>
           </Actions></Task>"#,
    );
    let texts: Vec<_> = task.actions.iter().map(TaskAction::text).collect();
    assert_eq!(
        texts,
        [
            "cmd.exe /c a && b A",
            "com:{58FB76B9-AC85-4E55-AC04-427593B1D060} x<y",
            "SendEmail",
        ]
    );
}

#[test]
fn rejects_dtd_depth_size_and_non_tasks() {
    let deep = format!("<Task>{}{}</Task>", "<a>".repeat(65), "</a>".repeat(65));
    let big = format!("<Task>{}</Task>", " ".repeat(1024 * 1024));
    let dtd = r#"<!DOCTYPE Task [<!ENTITY a "b">]><Task>&a;</Task>"#;
    for bad in [
        deep.as_str(),
        big.as_str(),
        dtd,
        "<foo/>",
        "",
        "<Task>&unknown;</Task>",
        "<Task/><Task/>",
    ] {
        assert!(parse_task_xml(bad.as_bytes()).is_err(), "{:.60}", bad);
    }
    let bytes = utf16(SAMPLE, false);
    for n in 0..bytes.len() {
        assert!(parse_task_xml(&bytes[..n]).is_err(), "{n}");
    }
}
