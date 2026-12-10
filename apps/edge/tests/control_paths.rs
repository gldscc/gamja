//! #647: `gamja-edge control-paths` is the deploy SSOT for the data-host -> `--role control`
//! split; every printed rule must agree with the data-role router predicate.

use gamja_edge::router::{
    EdgeRole, RequestMeta, RouteTarget, RouterConfig, render_control_paths, route,
};

fn data_denies(path: &str) -> bool {
    let cfg = RouterConfig::unified_default();
    let req = RequestMeta {
        method: "GET",
        path,
        ..Default::default()
    };
    matches!(route(EdgeRole::Data, &cfg, &req), RouteTarget::Deny { .. })
}

#[test]
fn rendered_control_paths_match_the_data_role_router() {
    let rendered = render_control_paths();
    assert!(rendered.contains("include under /console/api/admin\n"));
    assert!(rendered.contains("include under /v1/sys\n"));
    assert!(rendered.contains("exclude exact /auth/v1/authz/capabilities\n"));
    for line in rendered.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let [verb, kind, path] = fields[..] else {
            panic!("malformed control-paths line: {line}");
        };
        let mut probes = vec![path.to_owned()];
        match kind {
            "under" => probes.push(format!("{path}/x")),
            "exact" => {}
            other => panic!("unknown rule kind {other}"),
        }
        for probe in probes {
            assert_eq!(
                data_denies(&probe),
                verb == "include",
                "{line} probe {probe}"
            );
        }
    }
}

#[test]
fn user_console_and_streaming_paths_stay_on_the_data_role() {
    for path in [
        "/console/",
        "/console/user/",
        "/console/api/user/objects",
        "/auth/local/login",
        "/v2/",
        "/dav/x",
        "/bucket/key",
    ] {
        assert!(!data_denies(path), "{path} must stay on --role data");
    }
}
