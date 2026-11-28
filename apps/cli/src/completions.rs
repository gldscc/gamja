//! Shell completion script generator for `gamja completions <bash|zsh|fish>`.

use model::{Error, Result};

const TOP_COMMANDS: &[&str] = &[
    "status",
    "nodes",
    "join-token",
    "audit",
    "node",
    "repl",
    "gc",
    "topology",
    "placement",
    "table",
    "probe",
    "storage",
    "context",
    "completions",
    "preflight",
    "doctor",
    "diag",
    "top",
    "events",
    "hook",
    "backup",
    "quota",
    "ilm",
    "branch",
    "mount",
    "rag",
    "shield",
    "upgrade",
    "ask",
];

const GLOBAL_FLAGS: &[&str] = &[
    "--output",
    "--context",
    "--controller",
    "--pki-dir",
    "--agent",
    "--tls-dir",
    "--token",
    "--console",
    "--autopilot-url",
    "--help",
];

pub fn run(shell: &str) -> Result<()> {
    println!("{}", generate(shell)?);
    Ok(())
}

pub fn generate(shell: &str) -> Result<String> {
    match shell.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(generate_bash()),
        "zsh" => Ok(generate_zsh()),
        "fish" => Ok(generate_fish()),
        _ => Err(Error::InvalidArgument(
            "usage: gamja completions <bash|zsh|fish>",
        )),
    }
}

fn subcommands_for(cmd: &str) -> &'static str {
    match cmd {
        "context" => "list use set delete",
        "completions" => "bash zsh fish",
        "join-token" => "issue list revoke",
        "node" => "cordon uncordon drain maintenance",
        "repl" => "status step-down promote reconcile force-recover",
        "topology" => "plan plan-quorum plan-stripe cluster",
        "placement" => "policy",
        "table" => "list describe split-partition compact-vectors vector",
        "events" => "watch",
        "hook" => "list add delete test dlq replay",
        "backup" => "run verify restore schedule",
        "quota" => "list set",
        "ilm" => "list set",
        "branch" => "create list diff merge delete",
        "mount" => "create list delete",
        "rag" => "create list status delete",
        "shield" => "status quarantine unquarantine worm-list worm-seal worm-restore",
        "upgrade" => "plan verify",
        "storage" => {
            "create-image format-device inspect-devices inspect-stripes info gc-offline gc-physical join-image join-device grow-image grow-device replace-device remove-device block"
        }
        _ => "",
    }
}

fn generate_bash() -> String {
    let top = TOP_COMMANDS.join(" ");
    let flags = GLOBAL_FLAGS.join(" ");
    let mut cases = String::new();
    for &cmd in TOP_COMMANDS {
        let subs = subcommands_for(cmd);
        if !subs.is_empty() {
            cases.push_str(&format!(
                "        {cmd})\n            COMPREPLY=( $(compgen -W \"{subs} {flags}\" -- \"${{cur}}\") )\n            return 0\n            ;;\n"
            ));
        }
    }
    format!(
        r#"# bash completion for gamja
_gamja_completions() {{
    local cur prev cmd
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"

    case "${{prev}}" in
        --output|-o)
            COMPREPLY=( $(compgen -W "table json yaml" -- "${{cur}}") )
            return 0
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${{cur}}") )
            return 0
            ;;
    esac

    if [[ ${{COMP_CWORD}} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{top} {flags}" -- "${{cur}}") )
        return 0
    fi

    cmd="${{COMP_WORDS[1]}}"
    case "${{cmd}}" in
{cases}        *)
            COMPREPLY=( $(compgen -W "{flags}" -- "${{cur}}") )
            return 0
            ;;
    esac
}}
complete -F _gamja_completions gamja"#
    )
}

fn generate_zsh() -> String {
    let mut top_entries = String::new();
    for &cmd in TOP_COMMANDS {
        let desc = match cmd {
            "status" => "Show cluster or direct agent status",
            "nodes" => "List controllers and storage agents",
            "join-token" => "Manage one-time enrollment join tokens",
            "audit" => "Read immutable controller audit log",
            "node" => "Cordon, drain, or maintain a node",
            "repl" => "Manage Tier-1 quorum replication",
            "gc" => "Trigger online garbage collection",
            "topology" => "Plan placement, quorum, or stripe topologies",
            "placement" => "Inspect cluster placement policy and erasure status",
            "table" => "Manage tables and partitions",
            "probe" => "Run HTTP /livez or /readyz loopback probe",
            "storage" => "Run offline pool and block maintenance",
            "context" => "Manage multi-cluster CLI contexts",
            "completions" => "Generate shell completion scripts",
            "preflight" => "Run local and cluster preflight checks",
            "doctor" => "Run cluster and host health diagnostics",
            "diag" => "Build redacted .tar.zst diagnostics bundle",
            "top" => "Display live cluster telemetry summary",
            "events" => "Watch control-plane CloudEvents stream",
            "hook" => "Manage alerting hooks and DLQ",
            "backup" => "Run, verify, restore, or schedule backups",
            "quota" => "List or set tenant capacity and rate quotas",
            "ilm" => "List or set information lifecycle policies",
            "upgrade" => "Plan or verify rolling cluster upgrades",
            "shield" => "Manage ransomware shield, quarantine, and WORM locks",
            "ask" => "Ask Autopilot an operational question",
            _ => cmd,
        };
        top_entries.push_str(&format!("        '{cmd}:{desc}'\n"));
    }

    let mut sub_cases = String::new();
    for &cmd in TOP_COMMANDS {
        let subs = subcommands_for(cmd);
        if !subs.is_empty() {
            let quoted = subs
                .split_whitespace()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(" ");
            sub_cases.push_str(&format!(
                "        {cmd})\n            _values 'subcommand' {quoted}\n            ;;\n"
            ));
        }
    }

    format!(
        r#"#compdef gamja
# zsh completion for gamja

_gamja() {{
    local -a commands
    commands=(
{top_entries}    )

    _arguments -C \
        '(-o --output)'{{-o,--output}}'[Output format]:format:(table json yaml)' \
        '--context[Context profile name]:context:' \
        '--controller[Controller seed URLs]:urls:' \
        '--pki-dir[Controller mTLS PKI directory]:dir:_files -/' \
        '--agent[Direct agent host:port]:addr:' \
        '--tls-dir[Agent TLS directory]:dir:_files -/' \
        '--token[Bearer token]:token:' \
        '--console[Console HTTP URL]:url:' \
        '--autopilot-url[Autopilot HTTP URL]:url:' \
        '1: :->cmds' \
        '*::arg:->args'

    case "$state" in
        cmds)
            _describe -t commands 'gamja command' commands
            ;;
        args)
            case "$words[1]" in
{sub_cases}            esac
            ;;
    esac
}}

compdef _gamja gamja"#
    )
}

fn generate_fish() -> String {
    let mut lines = String::from("# fish completion for gamja\ncomplete -c gamja -f\n");
    for &cmd in TOP_COMMANDS {
        lines.push_str(&format!(
            "complete -c gamja -n '__fish_use_subcommand' -a '{cmd}'\n"
        ));
        let subs = subcommands_for(cmd);
        if !subs.is_empty() {
            for sub in subs.split_whitespace() {
                lines.push_str(&format!(
                    "complete -c gamja -n '__fish_seen_subcommand_from {cmd}' -a '{sub}'\n"
                ));
            }
        }
    }
    lines.push_str("complete -c gamja -l output -s o -xa 'table json yaml'\n");
    lines.push_str("complete -c gamja -l context -r\n");
    lines.push_str("complete -c gamja -l controller -r\n");
    lines.push_str("complete -c gamja -l pki-dir -r\n");
    lines.push_str("complete -c gamja -l agent -r\n");
    lines.push_str("complete -c gamja -l tls-dir -r\n");
    lines.push_str("complete -c gamja -l token -r\n");
    lines.push_str("complete -c gamja -l console -r\n");
    lines.push_str("complete -c gamja -l autopilot-url -r\n");
    lines.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_completions_for_all_shells() -> Result<()> {
        for shell in ["bash", "zsh", "fish"] {
            let script = generate(shell)?;
            assert!(script.contains("gamja"));
            assert!(script.contains("preflight"));
            assert!(script.contains("diag"));
            assert!(script.contains("hook"));
            assert!(script.contains("ask"));
            assert!(script.contains("autopilot-url"));
        }
        assert!(generate("powershell").is_err());
        Ok(())
    }
}
