use nyams_compose::Layout;

use crate::App;

/// Stable per-install id for the `nyams.install-id` label. The one
/// derivation lives in nyams-podman so compose labels and direct-op
/// verification can never disagree.
pub(super) fn install_id(app: &App) -> String {
    nyams_podman::install_id_for(&app.install_dir)
}

fn dir_names(path: &std::path::Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

/// First variant present in `names` (case-insensitive), returned with
/// its actual on-disk spelling.
fn find_variant<'a>(names: &'a [String], variants: &[&str]) -> Option<&'a str> {
    variants.iter().find_map(|variant| {
        names
            .iter()
            .find(|n| n.eq_ignore_ascii_case(variant))
            .map(String::as_str)
    })
}

/// Detect media layout: `Series/`+`Movies/` both at top means
/// /data/Series + /data/Movies, not an empty TRaSH tree beside the
/// real library. Anything less (lone Music/, only Series/) is
/// TRaSH — partial tree must never flip roots onto invented
/// siblings. Pure over names; media never moved.
pub(crate) fn detect_layout_from_names(top: &[String], media_sub: &[String]) -> Layout {
    let tv = find_variant(
        top,
        &["Series", "TV Shows", "TV", "Shows", "Television"],
    );
    let movies = find_variant(top, &["Movies", "Movie", "Films"]);
    let (Some(tv), Some(movies)) = (tv, movies) else {
        let _trash_tree = find_variant(media_sub, &["tv", "movies", "music"]);
        return Layout::Trash;
    };
    let music = find_variant(top, &["Music", "Audio", "Albums"]);
    // A missing Music sibling follows the naming style of what exists
    // (Series/Movies -> Music, tv/movies -> music).
    let capitalized = [tv, movies]
        .into_iter()
        .any(|n| n.chars().next().is_some_and(|c| c.is_ascii_uppercase()));
    Layout::Custom {
        tv: tv.to_string(),
        movies: movies.to_string(),
        music: music
            .unwrap_or(if capitalized { "Music" } else { "music" })
            .to_string(),
        downloads: find_variant(top, &["downloads", "torrents", "download"])
            .unwrap_or("downloads")
            .to_string(),
    }
}

pub(crate) fn detect_layout(media_directory: &std::path::Path) -> Layout {
    // Config crate detection is shared truth when it fires; local
    // detection applies same TV+Movies rule to broader variants.
    // Partial tree is TRaSH, never invented sibling roots.
    if let Some(detected) = nyams_config::detect_layout(media_directory) {
        return Layout::Custom {
            tv: detected.tv,
            movies: detected.movies,
            music: detected.music,
            downloads: detected.downloads,
        };
    }
    detect_layout_from_names(
        &dir_names(media_directory),
        &dir_names(&media_directory.join("media")),
    )
}

#[cfg(test)]
mod tests;
