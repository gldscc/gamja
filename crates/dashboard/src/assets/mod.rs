use auth::http::console::ConsoleAsset;

pub(crate) fn get(path: &str) -> Option<ConsoleAsset> {
    match path {
        "/console/" => Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/dist/index.html"),
        }),
        "/console/assets/console.js" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/dist/assets/console.js"),
        }),
        "/console/assets/console.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/dist/assets/console.css"),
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
        _ => None,
    }
}
