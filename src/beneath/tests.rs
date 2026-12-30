use lemonfiber_fixtures::scratch::Scratch;

use super::Beneath;

#[test]
fn a_note_is_let_go_where_it_is_there_or_not_and_said_where_it_cannot_be() {
    let dir = Scratch::new("beneath-let-go");
    let kept: Beneath<u32> = Beneath::new(dir.path(), "note.json");

    assert_eq!(kept.write(&7), Ok(()));
    assert_eq!(kept.read(), Ok(Some(7)));
    assert_eq!(kept.let_go(), Ok(()));
    assert_eq!(kept.let_go(), Ok(()));
    assert_eq!(kept.read(), Ok(None));

    assert!(std::fs::create_dir(dir.path().join("note.json")).is_ok());
    assert!(kept.let_go().is_err_and(|why| why.contains("note.json")));
}
