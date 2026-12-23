use super::super::test_support::*;
use super::*;
use nyams_compose::Layout;

#[test]
fn partial_media_tree_never_flips_layout() {
    // Upgrade audit S1-3: any one of TV/Movies/Music used to flip
    // roots onto a new empty tree. Now TV+Movies both required.
    assert_eq!(detect_layout_from_names(&names(&["Series"]), &[]), Layout::Trash);
    assert_eq!(detect_layout_from_names(&names(&["Movies"]), &[]), Layout::Trash);
    assert_eq!(detect_layout_from_names(&names(&["Music"]), &[]), Layout::Trash);
    assert_eq!(
        detect_layout_from_names(&names(&["media", "Music"]), &names(&["tv", "movies"])),
        Layout::Trash
    );
    let layout = detect_layout_from_names(&names(&["Series", "Movies"]), &[]);
    assert_eq!(layout.paths().0, "/data/Series");
    assert_eq!(layout.paths().1, "/data/Movies");
    assert_eq!(layout.paths().2, "/data/Music");
    let layout = detect_layout_from_names(&names(&["tv", "movies", "music"]), &[]);
    assert_eq!(layout.paths().0, "/data/tv");
    assert_eq!(layout.paths().2, "/data/music");
}
