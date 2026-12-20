use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, anyhow, bail};

use crate::cli::{DnsCommand, GroupCommand, NodeCommand, ProfileCommand, RuleCommand, SubCommand};
use crate::config_file::{
    NodeSection, SubscriptionSection, apply_profile_mutation_to_config, list_profiles_value,
    load_editable_file_config, load_file_with_overrides, resolve_and_validate, resolve_config_path,
    resolve_proxy_for_profile, save_editable_file_config,
};
use vnt_core::dns::direct::DirectDnsResolver;
use vnt_core::dns::fakeip::FakeIpPool;
use vnt_core::dns::{UnifiedDnsEngine, summarize_wire_answers};
use vnt_core::proxy::check_node_compiled_features;
use vnt_core::proxy::dialer::{OutboundDialer, build_simple_dns_query};
use vnt_core::proxy::health::NodePool;
use vnt_core::proxy::subscription::{
    load_cached_subscription, subscription_cache_path, update_subscription,
};
use vnt_core::proxy::uri::parse_proxy_uri;
use vnt_core::rules::{RuleEngine, refresh_rule_provider};
use vnt_core::utils::paths;

fn load_effective_proxy(
    cli_conf: Option<&Path>,
    overrides: &[String],
) -> anyhow::Result<(
    std::path::PathBuf,
    crate::config_file::ResolvedConfig,
    std::path::PathBuf,
)> {
    let conf_path = resolve_config_path(cli_conf)?;
    let (file_cfg, conf_dir) = load_file_with_overrides(&conf_path, overrides)?;
    let resolved = resolve_and_validate(&file_cfg, &conf_path, &conf_dir, false)?;
    let cache_dir = resolved
        .kernel_config
        .proxy
        .cache_dir
        .clone()
        .unwrap_or(paths::default_cache_dir()?);
    Ok((conf_path, resolved, cache_dir))
}

pub fn handle_node(
    action: NodeCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        NodeCommand::List => {
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "node.list",
                serde_json::json!({}),
            )? {
                let items = val
                    .get("nodes")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if json {
                    crate::control_cmd::print_json(&serde_json::Value::Array(items))?;
                } else if items.is_empty() {
                    println!("(暂无节点)");
                } else {
                    for it in &items {
                        let lat = it["latency_ms"]
                            .as_u64()
                            .map(|ms| format!("{ms}ms"))
                            .unwrap_or_else(|| "-".into());
                        let state = if it["circuit_open"].as_bool() == Some(true) {
                            "open"
                        } else {
                            "ok"
                        };
                        println!(
                            "{:<24} {:<12} {:<8} {}:{}  [{}] lat={} circuit={} tags={}",
                            it["name"].as_str().unwrap_or(""),
                            it["protocol"].as_str().unwrap_or(""),
                            it["transport"].as_str().unwrap_or(""),
                            it["server"].as_str().unwrap_or(""),
                            it["port"].as_u64().unwrap_or(0),
                            it["source"].as_str().unwrap_or(""),
                            lat,
                            state,
                            it["tags"]
                                .as_array()
                                .map(|a| a
                                    .iter()
                                    .filter_map(|v| v.as_str())
                                    .collect::<Vec<_>>()
                                    .join(","))
                                .unwrap_or_default()
                        );
                    }
                }
                return Ok(());
            }
            let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
            let mut items: Vec<serde_json::Value> = resolved
                .kernel_config
                .proxy
                .nodes
                .iter()
                .map(|n| {
                    serde_json::json!({
                        "name": n.name,
                        "server": n.server,
                        "port": n.port,
                        "protocol": n.protocol.kind_str(),
                        "transport": format!("{:?}", n.transport.kind).to_ascii_lowercase(),
                        "tags": n.tags,
                        "source": "config",
                    })
                })
                .collect();
            for sub in &resolved.kernel_config.proxy.subscriptions {
                if let Some((nodes, _)) = load_cached_subscription(&cache_dir, &sub.name) {
                    for n in nodes {
                        items.push(serde_json::json!({
                            "name": n.name,
                            "server": n.server,
                            "port": n.port,
                            "protocol": n.protocol.kind_str(),
                            "transport": format!("{:?}", n.transport.kind).to_ascii_lowercase(),
                            "tags": n.tags,
                            "source": format!("sub:{}", sub.name),
                        }));
                    }
                }
            }
            if json {
                crate::control_cmd::print_json(&serde_json::Value::Array(items))?;
            } else if items.is_empty() {
                println!("(暂无节点)");
            } else {
                for it in &items {
                    println!(
                        "{:<24} {:<12} {:<8} {}:{}  [{}] tags={}",
                        it["name"].as_str().unwrap_or(""),
                        it["protocol"].as_str().unwrap_or(""),
                        it["transport"].as_str().unwrap_or(""),
                        it["server"].as_str().unwrap_or(""),
                        it["port"].as_u64().unwrap_or(0),
                        it["source"].as_str().unwrap_or(""),
                        it["tags"]
                            .as_array()
                            .map(|a| a
                                .iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(","))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        NodeCommand::Add { name, uri } => {
            if target.is_some() {
                bail!(
                    "gbox node add 仅支持修改本机配置；远程更新请使用 gbox -t <target> config push"
                );
            }
            if !overrides.is_empty() {
                bail!("gbox node add 不接受 -o/--override 参数");
            }
            let parsed = parse_proxy_uri(&uri, Some(&name))?;
            check_node_compiled_features(&parsed)?;
            let conf_path = resolve_config_path(cli_conf)?;
            let mut doc = load_editable_file_config(&conf_path)?;
            if doc.nodes.iter().any(|n| n.name == parsed.name) {
                bail!("节点 '{}' 已存在于 {}", parsed.name, conf_path.display());
            }
            doc.nodes.push(NodeSection {
                name: parsed.name.clone(),
                uri: Some(uri),
                ..NodeSection::default()
            });
            save_editable_file_config(&conf_path, &doc)?;
            if json {
                crate::control_cmd::print_json(&serde_json::json!({
                        "status": "added",
                        "name": parsed.name,
                        "conf_file": conf_path,
                }))?;
            } else {
                println!("added node '{}' -> {}", parsed.name, conf_path.display());
            }
            Ok(())
        }
        NodeCommand::Remove { name } => {
            if target.is_some() {
                bail!(
                    "gbox node remove 仅支持修改本机配置；远程更新请使用 gbox -t <target> config push"
                );
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let mut doc = load_editable_file_config(&conf_path)?;
            let before = doc.nodes.len();
            doc.nodes.retain(|n| n.name != name);
            if doc.nodes.len() == before {
                bail!("配置文件中未找到节点 '{name}'");
            }
            save_editable_file_config(&conf_path, &doc)?;
            if json {
                crate::control_cmd::print_json(&serde_json::json!({
                        "status": "removed",
                        "name": name,
                }))?;
            } else {
                println!("removed node '{name}'");
            }
            Ok(())
        }
        NodeCommand::Test { name, probe_url } => {
            let results = if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "node.test",
                serde_json::json!({ "name": name, "url": probe_url }),
            )? {
                val.get("results")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            } else {
                let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
                let mut nodes = resolved.kernel_config.proxy.nodes.clone();
                for sub in &resolved.kernel_config.proxy.subscriptions {
                    if let Some((cnodes, _)) = load_cached_subscription(&cache_dir, &sub.name) {
                        nodes.extend(cnodes);
                    }
                }
                if let Some(target_name) = name {
                    nodes.retain(|n| n.name == target_name);
                    if nodes.is_empty() {
                        bail!("未找到节点 '{target_name}'");
                    }
                }
                let dialer = OutboundDialer::new(
                    resolved.kernel_config.global.outbound_interface.clone(),
                    Vec::new(),
                )?;
                let pool = NodePool::default();
                crate::control_cmd::block_on(async {
                    let mut rows = Vec::new();
                    for n in &nodes {
                        rows.push(match pool.probe_l4_node(n, &probe_url, &dialer).await {
                            Ok(ms) => serde_json::json!({"name": n.name, "ok": true, "latency_ms": ms}),
                            Err(e) => serde_json::json!({"name": n.name, "ok": false, "error": e.to_string()}),
                        });
                    }
                    rows
                })?
            };
            if json {
                crate::control_cmd::print_json(&serde_json::Value::Array(results))?;
            } else {
                for r in &results {
                    let n = r["name"].as_str().unwrap_or("");
                    if r["ok"].as_bool() == Some(true) {
                        println!("{n:<24} {} ms", r["latency_ms"].as_u64().unwrap_or(0));
                    } else {
                        println!(
                            "{n:<24} FAILED ({})",
                            r["error"].as_str().unwrap_or("unknown")
                        );
                    }
                }
            }
            Ok(())
        }
    }
}

pub fn handle_group(
    action: GroupCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        GroupCommand::List => {
            let groups = if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "group.list",
                serde_json::json!({}),
            )? {
                val.get("groups")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            } else {
                let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
                let mut all_nodes = resolved.kernel_config.proxy.nodes.clone();
                for sub in &resolved.kernel_config.proxy.subscriptions {
                    if let Some((cnodes, _)) = load_cached_subscription(&cache_dir, &sub.name) {
                        all_nodes.extend(cnodes);
                    }
                }
                let l3_names: Vec<String> = resolved
                    .kernel_config
                    .networks
                    .iter()
                    .map(|n| n.network_name.clone())
                    .collect();
                let pool = NodePool::default();
                pool.reload(
                    all_nodes,
                    resolved.kernel_config.proxy.groups.clone(),
                    l3_names,
                );
                pool.list_groups()
                    .into_iter()
                    .map(|(g, sel, cands)| {
                        serde_json::json!({
                            "name": g.name,
                            "strategy": format!("{:?}", g.strategy).to_ascii_lowercase(),
                            "current": sel,
                            "members": cands.into_iter().map(|c| c.id()).collect::<Vec<_>>(),
                        })
                    })
                    .collect()
            };
            if json {
                crate::control_cmd::print_json(&serde_json::Value::Array(groups))?;
            } else if groups.is_empty() {
                println!("(暂无 [[node_groups]])");
            } else {
                for g in &groups {
                    let members = g["members"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(serde_json::Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    println!(
                        "{} (strategy={}, active={}) -> [{}]",
                        g["name"].as_str().unwrap_or(""),
                        g["strategy"].as_str().unwrap_or(""),
                        g["current"].as_str().unwrap_or("-"),
                        members
                    );
                }
            }
            Ok(())
        }
        GroupCommand::Select { group, member } => {
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "group.select",
                serde_json::json!({ "group": group, "member": member }),
            )? {
                if json {
                    crate::control_cmd::print_json(&val)?;
                } else {
                    println!("group '{group}' selected '{member}' (live)");
                }
                return Ok(());
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let mut doc = load_editable_file_config(&conf_path)?;
            let gs = doc
                .node_groups
                .iter_mut()
                .find(|g| g.name == group)
                .ok_or_else(|| anyhow!("配置文件中未找到节点组 '{group}'"))?;
            gs.strategy = Some("select".to_string());
            gs.members.retain(|m| m != &member);
            gs.members.insert(0, member.clone());
            save_editable_file_config(&conf_path, &doc)?;
            if json {
                crate::control_cmd::print_json(&serde_json::json!({
                        "group": group,
                        "selected": member,
                }))?;
            } else {
                println!("group '{group}' selected '{member}'");
            }
            Ok(())
        }
    }
}

pub fn handle_sub(
    action: SubCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        SubCommand::List => {
            if target.is_some() {
                bail!(
                    "gbox sub list 仅读取本机配置；远程节点请使用 gbox -t <target> node list 或 sub update"
                );
            }
            let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
            let items: Vec<_> = resolved
                .kernel_config
                .proxy
                .subscriptions
                .iter()
                .map(|sub| {
                    let cached = load_cached_subscription(&cache_dir, &sub.name);
                    serde_json::json!({
                        "name": sub.name,
                        "url": sub.url,
                        "cached_nodes": cached.as_ref().map_or(0, |(n, _)| n.len()),
                        "format": cached.as_ref().map(|(_, m)| m.format.clone()),
                        "cache_file": subscription_cache_path(&cache_dir, &sub.name),
                    })
                })
                .collect();
            if json {
                crate::control_cmd::print_json(&serde_json::Value::Array(items))?;
            } else if items.is_empty() {
                println!("(暂无 [[subscriptions]])");
            } else {
                for it in &items {
                    println!(
                        "{:<18} cached={} format={} url={}",
                        it["name"].as_str().unwrap_or(""),
                        it["cached_nodes"].as_u64().unwrap_or(0),
                        it["format"].as_str().unwrap_or("-"),
                        it["url"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        SubCommand::Add { name, url } => {
            if target.is_some() {
                bail!("gbox sub add 仅修改本机配置；远程更新请使用 gbox -t <target> config push");
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let mut doc = load_editable_file_config(&conf_path)?;
            if doc.subscriptions.iter().any(|s| s.name == name) {
                bail!("订阅源 '{name}' 已存在");
            }
            doc.subscriptions.push(SubscriptionSection {
                name: name.clone(),
                url: url.clone(),
                interval_sec: Some(43200),
                auto_tags: Some(true),
                tags: None,
            });
            save_editable_file_config(&conf_path, &doc)?;
            println!("added subscription '{name}'");
            Ok(())
        }
        SubCommand::Remove { name } => {
            if target.is_some() {
                bail!(
                    "gbox sub remove 仅修改本机配置；远程更新请使用 gbox -t <target> config push"
                );
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let mut doc = load_editable_file_config(&conf_path)?;
            let before = doc.subscriptions.len();
            doc.subscriptions.retain(|s| s.name != name);
            if doc.subscriptions.len() == before {
                bail!("未找到订阅源 '{name}'");
            }
            save_editable_file_config(&conf_path, &doc)?;
            println!("removed subscription '{name}'");
            Ok(())
        }
        SubCommand::Update { name } => {
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "sub.update",
                serde_json::json!({ "name": name }),
            )? {
                let results = val
                    .get("results")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if json {
                    crate::control_cmd::print_json(&serde_json::Value::Array(results))?;
                } else {
                    for r in &results {
                        println!(
                            "updated sub '{}': format={} nodes={} skipped={}",
                            r["name"].as_str().unwrap_or(""),
                            r["format"].as_str().unwrap_or(""),
                            r["nodes"].as_u64().unwrap_or(0),
                            r["skipped"].as_u64().unwrap_or(0),
                        );
                    }
                }
                return Ok(());
            }
            let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
            let mut subs = resolved.kernel_config.proxy.subscriptions.clone();
            if let Some(target) = name {
                subs.retain(|s| s.name == target);
                if subs.is_empty() {
                    bail!("未找到订阅源 '{target}'");
                }
            }
            if subs.is_empty() {
                bail!("配置文件中没有已定义的 [[subscriptions]]");
            }
            let dialer = OutboundDialer::new(
                resolved.kernel_config.global.outbound_interface.clone(),
                Vec::new(),
            )?;
            let results = crate::control_cmd::block_on(async {
                let mut rows = Vec::new();
                for sub in &subs {
                    match update_subscription(sub, &cache_dir, &dialer).await {
                        Ok(out) => rows.push((
                            sub.name.clone(),
                            Ok((out.format, out.nodes.len(), out.skipped_count)),
                        )),
                        Err(err) => rows.push((sub.name.clone(), Err(err.to_string()))),
                    }
                }
                rows
            })?;
            for (sname, res) in results {
                match res {
                    Ok((fmt, cnt, skipped)) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({"name": sname, "format": fmt, "nodes": cnt, "skipped": skipped})
                            );
                        } else {
                            println!(
                                "updated sub '{sname}': format={fmt} nodes={cnt} skipped={skipped}"
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("sub '{sname}' update failed (retaining existing cache): {e}");
                    }
                }
            }
            Ok(())
        }
    }
}

pub fn handle_rule(
    action: RuleCommand,
    profile: Option<&str>,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        RuleCommand::List => {
            let params = match profile {
                Some(prof) => serde_json::json!({ "profile": prof }),
                None => serde_json::json!({}),
            };
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "rule.list",
                params,
            )? {
                print_rule_list(&val, json)?;
                return Ok(());
            }
            let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
            let p = match profile {
                Some(prof) => {
                    resolve_proxy_for_profile(&resolved.effective_file, &resolved.conf_dir, prof)?
                }
                None => resolved.kernel_config.proxy.clone(),
            };
            let engine =
                RuleEngine::new(p.rules_mode, p.default_rule_action.clone(), p.rules.clone());
            engine.load_cached_providers(&p.rule_providers, &cache_dir);
            let (mode, default_act, items, providers) = engine.snapshot();
            let mut bypass_rules_count = 0usize;
            let mut has_uid_rules = false;
            let rule_list: Vec<_> = items
                .iter()
                .map(|r| {
                    let stage = if r.is_bypass() {
                        bypass_rules_count += 1;
                        "bypass"
                    } else {
                        "normal"
                    };
                    let has_uid = r.has_uid_matcher();
                    if has_uid {
                        has_uid_rules = true;
                    }
                    if r.is_multi_condition() {
                        let conds: Vec<_> = r
                            .conditions_spec()
                            .into_iter()
                            .map(|(k, v)| serde_json::json!({ "type": k, "value": v }))
                            .collect();
                        serde_json::json!({
                            "conditions": conds,
                            "action": r.action.as_str(),
                            "stage": stage,
                            "has_uid": has_uid,
                        })
                    } else {
                        let (kind, value, action) = r.spec();
                        serde_json::json!({
                            "type": kind,
                            "value": value,
                            "action": action,
                            "stage": stage,
                            "has_uid": has_uid,
                        })
                    }
                })
                .collect();
            let prov_list: Vec<_> = providers
                .into_iter()
                .map(|(name, (e, s, v4, v6))| {
                    serde_json::json!({
                        "name": name,
                        "domains_exact": e,
                        "domain_suffixes": s,
                        "v4_cidrs": v4,
                        "v6_cidrs": v6,
                    })
                })
                .collect();
            let val = serde_json::json!({
                "profile": p.active_profile,
                "mode": format!("{mode:?}").to_ascii_lowercase(),
                "default_action": default_act.as_str(),
                "has_uid_rules": has_uid_rules,
                "bypass_rules_count": bypass_rules_count,
                "rules": rule_list,
                "providers": prov_list,
            });
            print_rule_list(&val, json)?;
            Ok(())
        }
        RuleCommand::Test {
            host_or_ip,
            port,
            uid,
        } => {
            let mut params = serde_json::json!({ "host_or_ip": host_or_ip, "port": port });
            if let Some(u) = uid {
                params["uid"] = serde_json::json!(u);
            }
            if let Some(prof) = profile {
                params["profile"] = serde_json::json!(prof);
            }
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "rule.test",
                params,
            )? {
                if json {
                    crate::control_cmd::print_json(&val)?;
                } else {
                    if let Some(p) = val["profile"].as_str() {
                        println!("profile      = {p}");
                    }
                    if let Some(u) = val["uid"].as_u64() {
                        println!("uid          = {u}");
                    }
                    println!("action       = {}", val["action"].as_str().unwrap_or(""));
                    println!(
                        "stage        = {}",
                        val["stage"].as_str().unwrap_or("normal")
                    );
                    println!(
                        "matched_rule = {}",
                        val["matched_rule"].as_str().unwrap_or("")
                    );
                    println!(
                        "is_layer0    = {}",
                        val["layer0"].as_bool().unwrap_or(false)
                    );
                }
                return Ok(());
            }
            let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
            let p = match profile {
                Some(prof) => {
                    resolve_proxy_for_profile(&resolved.effective_file, &resolved.conf_dir, prof)?
                }
                None => resolved.kernel_config.proxy.clone(),
            };
            let engine =
                RuleEngine::new(p.rules_mode, p.default_rule_action.clone(), p.rules.clone());
            engine.load_cached_providers(&p.rule_providers, &cache_dir);

            let (domain, ip) = if let Ok(addr) = host_or_ip.parse::<IpAddr>() {
                (None, Some(addr))
            } else {
                (Some(host_or_ip.as_str()), None)
            };
            let outcome = engine.evaluate_with_uid(domain, ip, port, uid);
            if json {
                crate::control_cmd::print_json(&serde_json::json!({
                        "profile": p.active_profile,
                        "input": host_or_ip,
                        "port": port,
                        "uid": uid,
                        "action": outcome.action.as_str(),
                        "stage": outcome.stage.as_str(),
                        "matched_rule": outcome.matched_rule,
                        "is_layer0": outcome.is_layer0,
                }))?;
            } else {
                if let Some(prof) = p.active_profile.as_deref() {
                    println!("profile      = {prof}");
                }
                if let Some(u) = uid {
                    println!("uid          = {u}");
                }
                println!("action       = {}", outcome.action.as_str());
                println!("stage        = {}", outcome.stage.as_str());
                println!("matched_rule = {}", outcome.matched_rule);
                println!("is_layer0    = {}", outcome.is_layer0);
            }
            Ok(())
        }
        RuleCommand::Update { name } => {
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "rule.update",
                serde_json::json!({ "name": name }),
            )? {
                let results = val
                    .get("results")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if json {
                    crate::control_cmd::print_json(&serde_json::Value::Array(results))?;
                } else {
                    for r in &results {
                        println!(
                            "updated provider '{}': exact={} suffix={} v4={} v6={}",
                            r["name"].as_str().unwrap_or(""),
                            r["domains_exact"].as_u64().unwrap_or(0),
                            r["domain_suffixes"].as_u64().unwrap_or(0),
                            r["v4_cidrs"].as_u64().unwrap_or(0),
                            r["v6_cidrs"].as_u64().unwrap_or(0),
                        );
                    }
                }
                return Ok(());
            }
            let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
            let mut defs = resolved.kernel_config.proxy.rule_providers.clone();
            if let Some(target) = name {
                defs.retain(|d| d.name == target);
                if defs.is_empty() {
                    bail!("未找到 [[rule_providers]] '{target}'");
                }
            }
            if defs.is_empty() {
                bail!("未配置任何 [[rule_providers]]");
            }
            let dialer = OutboundDialer::new(
                resolved.kernel_config.global.outbound_interface.clone(),
                Vec::new(),
            )?;
            crate::control_cmd::block_on(async {
                for def in &defs {
                    match refresh_rule_provider(def, &cache_dir, &dialer).await {
                        Ok(c) => {
                            let (e, s, v4, v6) = c.stats();
                            println!(
                                "updated provider '{}': exact={} suffix={} v4={} v6={}",
                                def.name, e, s, v4, v6
                            );
                        }
                        Err(err) => {
                            eprintln!("provider '{}' update failed: {err}", def.name);
                        }
                    }
                }
            })?;
            Ok(())
        }
    }
}

pub fn handle_dns(
    action: DnsCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    if matches!(action, DnsCommand::Flush) {
        let val = crate::control_cmd::rpc_call(
            target,
            cli_conf,
            overrides,
            "dns.flush",
            serde_json::json!({}),
        )?;
        if json {
            crate::control_cmd::print_json(&val)?;
        } else {
            println!("DNS cache and FakeIP pool flushed");
        }
        return Ok(());
    }
    if let Some(val) = match &action {
        DnsCommand::Status => crate::control_cmd::try_daemon_rpc(
            target,
            cli_conf,
            overrides,
            "dns.status",
            serde_json::json!({}),
        )?,
        DnsCommand::Resolve { domain, qtype } => crate::control_cmd::try_daemon_rpc(
            target,
            cli_conf,
            overrides,
            "dns.resolve",
            serde_json::json!({ "domain": domain, "qtype": qtype }),
        )?,
        DnsCommand::Flush => unreachable!(),
    } {
        if json {
            crate::control_cmd::print_json(&val)?;
        } else {
            match &action {
                DnsCommand::Status => {
                    println!(
                        "listen        = {}",
                        val["listen"].as_str().unwrap_or("off")
                    );
                    println!(
                        "hijack_tun_53 = {}",
                        val["hijack_tun_53"].as_bool().unwrap_or(false)
                    );
                    println!(
                        "fakeip        = {} ({}, v4_used={}, v6_used={})",
                        val["fakeip"]["enabled"].as_bool().unwrap_or(false),
                        val["fakeip"]["ipv4_cidr"].as_str().unwrap_or("-"),
                        val["fakeip"]["allocated_v4"].as_u64().unwrap_or(0),
                        val["fakeip"]["allocated_v6"].as_u64().unwrap_or(0),
                    );
                    println!(
                        "direct_active = {} (cache={})",
                        val["direct"]["active_upstream"].as_str().unwrap_or("-"),
                        val["direct"]["cache_entries"].as_u64().unwrap_or(0),
                    );
                }
                DnsCommand::Resolve { domain, qtype } => {
                    println!("domain  = {domain} ({qtype})");
                    println!("rcode   = {}", val["rcode"].as_u64().unwrap_or(0));
                    println!("answers = {}", val["answers"]);
                }
                DnsCommand::Flush => unreachable!(),
            }
        }
        return Ok(());
    }
    let (_conf, resolved, cache_dir) = load_effective_proxy(cli_conf, overrides)?;
    let p = &resolved.kernel_config.proxy;
    match action {
        DnsCommand::Status => {
            if json {
                crate::control_cmd::print_json(&serde_json::json!({
                        "listen": resolved.kernel_config.global.dns_listen.map(|a| a.to_string()),
                        "hijack_tun_53": p.dns_hijack_tun_53,
                        "fakeip_enabled": p.dns_fakeip.enabled,
                        "fakeip_v4_cidr": p.dns_fakeip.ipv4_cidr.to_string(),
                        "fakeip_v6_cidr": p.dns_fakeip.ipv6_cidr.map(|c| c.to_string()),
                        "direct_upstreams": p.dns_direct.upstreams,
                        "sniffing": {
                            "tls": p.sniff.tls,
                            "http": p.sniff.http,
                            "override_dest": p.sniff.override_dest,
                        }
                }))?;
            } else {
                println!(
                    "listen        = {}",
                    resolved
                        .kernel_config
                        .global
                        .dns_listen
                        .map_or_else(|| "off".to_string(), |a| a.to_string())
                );
                println!("hijack_tun_53 = {}", p.dns_hijack_tun_53);
                println!(
                    "fakeip        = {} ({})",
                    p.dns_fakeip.enabled, p.dns_fakeip.ipv4_cidr
                );
                println!("upstreams     = {:?}", p.dns_direct.upstreams);
            }
            Ok(())
        }
        DnsCommand::Resolve { domain, qtype } => {
            let qt = match qtype.trim().to_ascii_uppercase().as_str() {
                "A" => 1u16,
                "AAAA" => 28,
                "HTTPS" => 65,
                "SVCB" => 64,
                other => other
                    .parse::<u16>()
                    .context("未知 qtype（支持 A / AAAA / HTTPS）")?,
            };
            let engine =
                RuleEngine::new(p.rules_mode, p.default_rule_action.clone(), p.rules.clone());
            engine.load_cached_providers(&p.rule_providers, &cache_dir);
            let dialer = OutboundDialer::new(
                resolved.kernel_config.global.outbound_interface.clone(),
                Vec::new(),
            )?;
            let direct = DirectDnsResolver::new(p.dns_direct.clone(), dialer);
            let fakeip = FakeIpPool::new(p.dns_fakeip.clone());
            let dns = UnifiedDnsEngine::new(engine, direct, fakeip.clone(), p.dns_hijack_tun_53);

            let query = build_simple_dns_query(&domain, qt);
            let resp = crate::control_cmd::block_on(dns.resolve_non_local(&query))?
                .ok_or_else(|| anyhow!("DNS 解析未返回有效报文"))?;

            if let Some(answers) = summarize_wire_answers(&resp) {
                if json {
                    crate::control_cmd::print_json(&serde_json::json!({
                        "domain": domain,
                        "qtype": qtype,
                        "rcode": resp[3] & 0x0f,
                        "answers": answers,
                    }))?;
                } else {
                    println!("domain  = {domain} ({qtype})");
                    println!("rcode   = {}", resp[3] & 0x0f);
                    println!("answers = {:?}", answers);
                }
            } else {
                println!(
                    "domain = {domain} ({qtype}) rcode={} answers={} ns={}",
                    resp[3] & 0x0f,
                    u16::from_be_bytes([resp[6], resp[7]]),
                    u16::from_be_bytes([resp[8], resp[9]])
                );
            }
            Ok(())
        }
        DnsCommand::Flush => unreachable!(),
    }
}

fn print_rule_list(val: &serde_json::Value, json: bool) -> anyhow::Result<()> {
    if json {
        crate::control_cmd::print_json(val)?;
        return Ok(());
    }
    println!(
        "profile={}, mode={}, default_action={}, bypass={}, has_uid={}",
        val["profile"].as_str().unwrap_or("-"),
        val["mode"].as_str().unwrap_or(""),
        val["default_action"].as_str().unwrap_or(""),
        val["bypass_rules_count"].as_u64().unwrap_or(0),
        val["has_uid_rules"].as_bool().unwrap_or(false),
    );
    if let Some(provs) = val["providers"].as_array()
        && !provs.is_empty()
    {
        println!("providers:");
        for p in provs {
            println!(
                "  {}: exact={} suffix={} v4={} v6={}",
                p["name"].as_str().unwrap_or(""),
                p["domains_exact"].as_u64().unwrap_or(0),
                p["domain_suffixes"].as_u64().unwrap_or(0),
                p["v4_cidrs"].as_u64().unwrap_or(0),
                p["v6_cidrs"].as_u64().unwrap_or(0),
            );
        }
    }
    if let Some(rules) = val["rules"].as_array() {
        println!("rules ({}):", rules.len());
        for r in rules {
            let stage = r["stage"].as_str().unwrap_or("normal");
            if let Some(conds) = r["conditions"].as_array() {
                let expr = conds
                    .iter()
                    .map(|c| {
                        let k = c["type"].as_str().unwrap_or("");
                        match c["value"].as_str() {
                            Some(v) if !v.is_empty() => format!("{k}:{v}"),
                            _ => k.to_string(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" AND ");
                println!("  [{stage}] {expr}, {}", r["action"].as_str().unwrap_or(""));
            } else {
                println!(
                    "  [{stage}] {}, {}, {}",
                    r["type"].as_str().unwrap_or(""),
                    r["value"].as_str().unwrap_or(""),
                    r["action"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(())
}

fn print_profile_list(val: &serde_json::Value, json: bool) -> anyhow::Result<()> {
    if json {
        crate::control_cmd::print_json(val)?;
        return Ok(());
    }
    let Some(list) = val["profiles"].as_array() else {
        println!(
            "active_profile = {}",
            val["active_profile"].as_str().unwrap_or("-")
        );
        return Ok(());
    };
    if list.is_empty() {
        println!(
            "(暂无 [[profiles]]，active_profile = {})",
            val["active_profile"].as_str().unwrap_or("-")
        );
        return Ok(());
    }
    for p in list {
        let marker = if p["active"].as_bool() == Some(true) {
            "*"
        } else {
            " "
        };
        let rules_info = if p["inherits_global_rules"].as_bool() == Some(true) {
            format!("rules=global({})", p["rules_count"].as_u64().unwrap_or(0))
        } else {
            format!("rules={}", p["rules_count"].as_u64().unwrap_or(0))
        };
        println!(
            "{} {} ({rules_info})",
            marker,
            p["name"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

fn run_profile_mutation(
    op: &str,
    params: serde_json::Value,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    let method = format!("profile.{op}");
    let (resp, via_rpc) = if let Some(val) =
        crate::control_cmd::try_daemon_rpc(target, cli_conf, overrides, &method, params.clone())?
    {
        (val, true)
    } else {
        let conf_path = resolve_config_path(cli_conf)?;
        let mut doc = load_editable_file_config(&conf_path)?;
        let val = apply_profile_mutation_to_config(&mut doc, op, &params)?;
        save_editable_file_config(&conf_path, &doc)?;
        (val, false)
    };
    if json {
        return crate::control_cmd::print_json(&resp);
    }
    let suffix = if via_rpc {
        " (applied & committed)"
    } else {
        ""
    };
    match op {
        "use" => println!(
            "active_profile = {}{suffix}",
            resp["active_profile"].as_str().unwrap_or("-")
        ),
        "add" => println!(
            "added profile '{}' (template={}){suffix}",
            resp["added"].as_str().unwrap_or("-"),
            resp["template"].as_str().unwrap_or("default"),
        ),
        "remove" => println!(
            "removed profile '{}' (active_profile = {}){suffix}",
            resp["removed"].as_str().unwrap_or("-"),
            resp["active_profile"].as_str().unwrap_or("-"),
        ),
        "reset" => println!(
            "reset default profiles (active_profile = {}){suffix}",
            resp["active_profile"].as_str().unwrap_or("-"),
        ),
        _ => {}
    }
    Ok(())
}

pub fn handle_profile(
    action: ProfileCommand,
    target: Option<&str>,
    cli_conf: Option<&Path>,
    overrides: &[String],
    json: bool,
) -> anyhow::Result<()> {
    match action {
        ProfileCommand::List => {
            if let Some(val) = crate::control_cmd::try_daemon_rpc(
                target,
                cli_conf,
                overrides,
                "profile.list",
                serde_json::json!({}),
            )? {
                return print_profile_list(&val, json);
            }
            let conf_path = resolve_config_path(cli_conf)?;
            let (file_cfg, _) = load_file_with_overrides(&conf_path, overrides)?;
            print_profile_list(&list_profiles_value(&file_cfg), json)
        }
        ProfileCommand::Use { name } => run_profile_mutation(
            "use",
            serde_json::json!({ "name": name }),
            target,
            cli_conf,
            overrides,
            json,
        ),
        ProfileCommand::Add { name, template } => run_profile_mutation(
            "add",
            serde_json::json!({ "name": name, "template": template.as_str() }),
            target,
            cli_conf,
            overrides,
            json,
        ),
        ProfileCommand::Remove { name } => run_profile_mutation(
            "remove",
            serde_json::json!({ "name": name }),
            target,
            cli_conf,
            overrides,
            json,
        ),
        ProfileCommand::Reset => run_profile_mutation(
            "reset",
            serde_json::json!({}),
            target,
            cli_conf,
            overrides,
            json,
        ),
    }
}
