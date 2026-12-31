use lemonfiber_fixtures::scratch::Scratch;

use super::Beneath;

#[test]
fn a_note_is_let_go_where_it_is_there_or_not_and_said_where_it_cannot_be() {
    let dir = Scratch::new("beneath-let-go");
    let kept: Beneath<u32> = Beneath::new(dir.path(), "note.json");

    assert!(kept.write(&7).is_ok());
    assert_eq!(kept.read().ok(), Some(Some(7)));
    assert!(kept.let_go().is_ok());
    assert!(kept.let_go().is_ok());
    assert_eq!(kept.read().ok(), Some(None));

    assert!(std::fs::create_dir(dir.path().join("note.json")).is_ok());
    for stuck in [kept.let_go().err(), kept.read().err()] {
        assert!(stuck.is_some_and(|why| why.to_string().contains("note.json")));
    }
}
