use auth::http::console::ConsoleAsset;

include!(concat!(env!("OUT_DIR"), "/dist_assets.rs"));

pub(crate) fn get(path: &str) -> Option<ConsoleAsset> {
    match path {
        "/console/" => Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/dist/index.html"),
        }),
        "/console/404" => Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/not-found.html"),
        }),
        "/console/assets/favicon.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/favicon.svg"),
        }),
        "/console/assets/brand/logo.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/logo.svg"),
        }),
        "/console/assets/brand/logo-inverse.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/logo-inverse.svg"),
        }),
        "/console/assets/brand/mark.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/mark.svg"),
        }),
        "/console/assets/brand/mark-inverse.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/mark-inverse.svg"),
        }),
        other => get_dist_asset(other),
    }
}
