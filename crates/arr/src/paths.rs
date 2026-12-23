// Paths: MEDIA_DIRECTORY is /data in containers; host paths under it
// translate to /data/... in-container and vice versa. Untranslated
// paths point nowhere on the reading side.

fn clean_abs_path(path: &str) -> Option<String> {
    let path = path.trim();
    if !path.starts_with('/') || path.split('/').any(|c| c == "..") {
        return None;
    }
    let cleaned = path.trim_end_matches('/');
    Some(if cleaned.is_empty() {
        "/".to_string()
    } else {
        cleaned.to_string()
    })
}

/// Host path -> /data path; None if not under media dir (boundary-checked).
pub fn translate_host_path_to_container(path: &str, media_directory: &str) -> Option<String> {
    let path = clean_abs_path(path)?;
    let media = clean_abs_path(media_directory)?;
    if path == media {
        return Some("/data".to_string());
    }
    if media == "/" {
        return Some(format!("/data{path}"));
    }
    path.strip_prefix(&format!("{media}/"))
        .map(|rest| format!("/data/{rest}"))
}

pub fn translate_container_path_to_host(path: &str, media_directory: &str) -> Option<String> {
    let path = clean_abs_path(path)?;
    let media = clean_abs_path(media_directory)?;
    if path == "/data" {
        return Some(media);
    }
    path.strip_prefix("/data/").map(|rest| {
        if media == "/" {
            format!("/{rest}")
        } else {
            format!("{media}/{rest}")
        }
    })
}
