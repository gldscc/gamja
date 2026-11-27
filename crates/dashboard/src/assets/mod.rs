use auth::http::console::ConsoleAsset;
pub(crate) fn get(path: &str) -> Option<ConsoleAsset> {
    match path {
        "/console/assets/styles/containers.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/containers.css"),
        }),
        "/console/assets/app/user/uploads/api.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/uploads/api.mjs"),
        }),
        "/console/assets/app/user/uploads/hash.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/uploads/hash.mjs"),
        }),
        "/console/assets/app/user/uploads/transfer.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/uploads/transfer.mjs"),
        }),
        "/console/assets/app/user/uploads/views.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/uploads/views.mjs"),
        }),
        "/console/assets/app/vendor/noble-hashes/sha2.js" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/vendor/noble-hashes/sha2.js"),
        }),
        "/console/assets/app/vendor/noble-hashes/_md.js" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/vendor/noble-hashes/_md.js"),
        }),
        "/console/assets/app/vendor/noble-hashes/utils.js" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/vendor/noble-hashes/utils.js"),
        }),
        "/console/assets/app/vendor/noble-hashes/_u64.js" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/vendor/noble-hashes/_u64.js"),
        }),
        "/console/assets/app/vendor/noble-hashes/LICENSE" => Some(ConsoleAsset {
            content_type: "text/plain; charset=utf-8",
            bytes: include_bytes!("../../ui/app/vendor/noble-hashes/LICENSE"),
        }),
        "/console/assets/app/user/containers/main.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/containers/main.mjs"),
        }),
        "/console/assets/app/controls/quick-open.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/controls/quick-open.mjs"),
        }),
        "/console/assets/app/controls/tooltip.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/controls/tooltip.mjs"),
        }),
        "/console/assets/styles/tooltip.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/tooltip.css"),
        }),
        "/console/assets/app/user/registry/main.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/registry/main.mjs"),
        }),
        "/console/assets/app/user/registry/views.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/registry/views.mjs"),
        }),
        "/console/assets/styles/registry.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/registry.css"),
        }),
        "/console/assets/app/user/files/views.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/files/views.mjs"),
        }),
        "/console/assets/app/user/files/actions.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/files/actions.mjs"),
        }),
        "/console/assets/app/controls/pagination.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/controls/pagination.mjs"),
        }),
        "/console/assets/styles/pagination.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/pagination.css"),
        }),
        "/console/assets/app/controls/select.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/controls/select.mjs"),
        }),
        "/console/assets/styles/select.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/select.css"),
        }),
        "/console/assets/app/user/navigation.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/navigation.mjs"),
        }),
        "/console/assets/app/user/main.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/main.mjs"),
        }),
        "/console/assets/app/user/guide.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/guide.mjs"),
        }),
        "/console/assets/app/user/views.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/user/views.mjs"),
        }),
        "/console/assets/styles/user.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/user.css"),
        }),

        "/console/assets/app/views/management.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/management.mjs"),
        }),
        "/console/404" => Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/not-found.html"),
        }),
        "/console/assets/app/views/states.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/states.mjs"),
        }),
        "/console/assets/styles/states.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/states.css"),
        }),
        "/console/assets/app/api.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/api.mjs"),
        }),
        "/console/assets/app/charts.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/charts.mjs"),
        }),
        "/console/assets/app/format.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/format.mjs"),
        }),
        "/console/assets/app/i18n.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/i18n.mjs"),
        }),
        "/console/assets/app/main.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/main.mjs"),
        }),
        "/console/assets/app/views/access.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/access.mjs"),
        }),
        "/console/assets/app/views/activity.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/activity.mjs"),
        }),
        "/console/assets/app/views/cluster.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/cluster.mjs"),
        }),
        "/console/assets/app/views/overview.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/overview.mjs"),
        }),
        "/console/assets/app/views/ops.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/ops.mjs"),
        }),
        "/console/assets/app/views/primitives.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/primitives.mjs"),
        }),
        "/console/assets/app/views/shared.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/shared.mjs"),
        }),
        "/console/assets/app/views/tables.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/tables.mjs"),
        }),
        "/console/assets/app/views/volumes.mjs" => Some(ConsoleAsset {
            content_type: "text/javascript; charset=utf-8",
            bytes: include_bytes!("../../ui/app/views/volumes.mjs"),
        }),
        "/console/assets/brand/identity.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/identity.svg"),
        }),
        "/console/assets/brand/logo-inverse.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/logo-inverse.svg"),
        }),
        "/console/assets/brand/logo.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/logo.svg"),
        }),
        "/console/assets/brand/mark-inverse.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/mark-inverse.svg"),
        }),
        "/console/assets/brand/mark.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/mark.svg"),
        }),
        "/console/assets/favicon.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/favicon.svg"),
        }),
        "/console/" => Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/index.html"),
        }),
        "/console/assets/styles/components.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/components.css"),
        }),
        "/console/assets/styles/layout.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/layout.css"),
        }),
        "/console/assets/styles/main.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/main.css"),
        }),
        "/console/assets/styles/tokens.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/tokens.css"),
        }),
        "/console/assets/styles/views.css" => Some(ConsoleAsset {
            content_type: "text/css; charset=utf-8",
            bytes: include_bytes!("../../ui/styles/views.css"),
        }),
        _ => None,
    }
}
