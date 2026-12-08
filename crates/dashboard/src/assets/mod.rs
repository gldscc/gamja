#[cfg(any(feature = "user-ui", feature = "admin-ui"))]
use auth::http::console::ConsoleAsset;

#[cfg(feature = "user-ui")]
include!(concat!(env!("OUT_DIR"), "/user_dist_assets.rs"));

#[cfg(feature = "admin-ui")]
include!(concat!(env!("OUT_DIR"), "/admin_dist_assets.rs"));

#[cfg(any(feature = "user-ui", feature = "admin-ui"))]
fn get_shared_asset(path: &str) -> Option<ConsoleAsset> {
    match path {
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

/// Returns an embedded asset from the User Portal frontend bundle (`ui/dist-user/`).
#[cfg(feature = "user-ui")]
pub fn get_user_asset(path: &str) -> Option<ConsoleAsset> {
    if path == "/console/" {
        return Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/dist-user/index.html"),
        });
    }
    get_shared_asset(path).or_else(|| get_user_dist_asset(path))
}

/// Returns an embedded asset from the Admin Console frontend bundle (`ui/dist-admin/`).
#[cfg(feature = "admin-ui")]
pub fn get_admin_asset(path: &str) -> Option<ConsoleAsset> {
    if path == "/console/" {
        return Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/dist-admin/index.html"),
        });
    }
    get_shared_asset(path).or_else(|| get_admin_dist_asset(path))
}

/// Phase-1 compatibility shim serving both the Admin Console (`/console/*`) and User Portal
/// (`/console/user/*`) from the combined `gamja-console` server until Phase 2 splits the binary.
#[cfg(feature = "admin-ui")]
pub fn get_asset(path: &str) -> Option<ConsoleAsset> {
    #[cfg(feature = "user-ui")]
    {
        if path == "/console/user/" {
            return get_user_asset("/console/");
        }
        if let Some(rest) = path.strip_prefix("/console/user/assets/") {
            let normalized = format!("/console/assets/{rest}");
            return get_user_asset(&normalized);
        }
    }
    get_admin_asset(path)
}

#[cfg(feature = "admin-ui")]
pub(crate) fn get(path: &str) -> Option<ConsoleAsset> {
    get_asset(path)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "user-ui")]
    #[test]
    fn user_asset_bundle_serves_shell_scripts_styles_and_brand_marks() {
        let shell = super::get_user_asset("/console/").expect("user shell index.html");
        assert!(shell.content_type.starts_with("text/html"));
        let html = std::str::from_utf8(shell.bytes).expect("utf8 html");
        assert!(html.contains("./assets/console.js"));
        assert!(html.contains("./assets/console.css"));

        let js = super::get_user_asset("/console/assets/console.js").expect("user console.js");
        assert!(js.content_type.starts_with("text/javascript"));
        assert!(!js.bytes.is_empty());

        let css = super::get_user_asset("/console/assets/console.css").expect("user console.css");
        assert!(css.content_type.starts_with("text/css"));
        assert!(!css.bytes.is_empty());

        assert!(super::get_user_asset("/console/assets/favicon.svg").is_some());
        assert!(super::get_user_asset("/console/404").is_some());
        assert!(super::get_user_asset("/console/assets/nonexistent.js").is_none());
    }

    #[cfg(feature = "admin-ui")]
    #[test]
    fn admin_asset_bundle_serves_shell_scripts_styles_and_compat_shim() {
        let shell = super::get_admin_asset("/console/").expect("admin shell index.html");
        assert!(shell.content_type.starts_with("text/html"));
        let html = std::str::from_utf8(shell.bytes).expect("utf8 html");
        assert!(html.contains("/console/assets/console.js"));
        assert!(html.contains("/console/assets/console.css"));

        let compat = super::get_asset("/console/").expect("compat shell index.html");
        assert_eq!(compat.bytes, shell.bytes);

        #[cfg(feature = "user-ui")]
        {
            let user_shell = super::get_asset("/console/user/").expect("compat user shell");
            let expected_user_shell = super::get_user_asset("/console/").expect("user shell");
            assert_eq!(user_shell.bytes, expected_user_shell.bytes);

            let user_js =
                super::get_asset("/console/user/assets/console.js").expect("compat user js");
            let expected_user_js =
                super::get_user_asset("/console/assets/console.js").expect("user js");
            assert_eq!(user_js.bytes, expected_user_js.bytes);
            assert_ne!(
                user_js.bytes,
                super::get_admin_asset("/console/assets/console.js")
                    .unwrap()
                    .bytes
            );
        }

        let js = super::get_admin_asset("/console/assets/console.js").expect("admin console.js");
        assert!(js.content_type.starts_with("text/javascript"));
        assert!(!js.bytes.is_empty());

        let css = super::get_admin_asset("/console/assets/console.css").expect("admin console.css");
        assert!(css.content_type.starts_with("text/css"));
        assert!(!css.bytes.is_empty());

        assert!(super::get_admin_asset("/console/assets/favicon.svg").is_some());
        assert!(super::get_admin_asset("/console/404").is_some());
        assert!(super::get_admin_asset("/console/assets/nonexistent.js").is_none());
    }
}
