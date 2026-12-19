use super::super::invoke_bytes;
use serde_json::{Value, json};

fn invoke(command: Value) -> Value {
    serde_json::from_slice(&invoke_bytes(&serde_json::to_vec(&command).unwrap())).unwrap()
}

fn scoped(source: &str, global: Value, profile: Value) -> Value {
    invoke(json!({"method": "composeConfig", "payload": {
        "sourceYaml": source, "profileName": "Home",
        "globalOverrides": global, "profileOverrides": profile
    }}))
}

fn call(source: &str, mut in_evaluation_order: Value) -> Value {
    // Most cases describe the timeline; the public request uses highest-first lists.
    in_evaluation_order.as_array_mut().unwrap().reverse();
    scoped(source, json!({}), json!({"local": in_evaluation_order}))
}

fn candidate(source: &str, documents: Value) -> serde_yaml_ng::Value {
    let response = call(source, documents);
    assert_eq!(response["success"], true, "{response}");
    serde_yaml_ng::from_str(response["data"]["configYaml"].as_str().unwrap()).unwrap()
}
fn document(id: &str, yaml: &str) -> Value {
    json!({"id":id,"yaml":yaml})
}

fn yaml(id: &str, fragment: &str) -> Value {
    let mut text = String::from("merge:\n");
    for line in fragment.lines() {
        text.push_str("  ");
        text.push_str(line);
        text.push('\n');
    }
    document(id, &text)
}
fn js(id: &str, script: &str) -> Value {
    document(
        id,
        &serde_yaml_ng::to_string(&json!({"js":{"source":script}})).unwrap(),
    )
}
const SOURCE: &str =
    "# original\nmixed-port: 7890\nproxies: [{name: Sub, type: direct}]\nrules: ['MATCH,Sub']\n";

#[test]
fn whole_files_apply_by_scope_list_and_phase() {
    let global = json!({
        "subscriptions": [
            js("gs-first", "function main(c){c.order.push('gs-first');return c;}"),
            document("gs-last", "name: Setup\nmerge: {order: [gs-last]}")
        ],
        "local": [
            js("gl-first", "function main(c){c.order.push('gl-first');return c;}"),
            js("gl-last", "function main(c){c.order.push('gl-last');return c;}")
        ]
    });
    let profile = json!({
        "subscriptions": [
            js("ps-first", "function main(c){c.order.push('ps-first');return c;}"),
            js("ps-last", "function main(c){c.order.push('ps-last');return c;}")
        ],
        "local": [
            js("pl-first", "function main(c){c.order.push('pl-first');return c;}"),
            document("pl-last", r#"
name: Same file
js:
  source: |
    function main(c, profile) {
      if (profile !== 'Home' || c.rules[0] !== 'DOMAIN,work.example,DIRECT') throw new Error('order');
      c.order.push('pl-last');
      return c;
    }
merge:
  rules: ['DOMAIN,work.example,DIRECT']
"#)
        ]
    });
    let result = scoped(SOURCE, global, profile);
    assert_eq!(result["success"], true, "{result}");
    let out: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(result["data"]["configYaml"].as_str().unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(&out["order"]).unwrap(),
        json!([
            "gs-last", "gs-first", "gl-last", "gl-first", "ps-last", "ps-first", "pl-last",
            "pl-first"
        ])
    );
    assert_eq!(out["rules"][1], "MATCH,Sub");
    for key in ["name", "merge", "js"] {
        assert!(out.get(key).is_none());
    }
    let profile_only = invoke(json!({"method":"composeConfig","payload":{
        "sourceYaml":SOURCE,"profileName":"Home",
        "profileOverrides":{"subscriptions":[document("own","merge: {ipv6: true}")]}
    }}));
    assert_eq!(profile_only["success"], true, "{profile_only}");
    assert!(
        profile_only["data"]["configYaml"]
            .as_str()
            .unwrap()
            .contains("ipv6: true")
    );
    let empty = invoke(
        json!({"method":"composeConfig","payload":{"sourceYaml":SOURCE,"profileName":"Home"}}),
    );
    assert_eq!(empty["data"]["configYaml"], SOURCE);
}

#[test]
fn document_schema_rejects_invalid_input_without_publishing_a_partial_merge() {
    for text in [
        "",
        "# only a comment",
        "[]",
        "{}",
        "name: Alone",
        "name: ' '\nmerge: {}",
        "name: 1\nmerge: {}",
        "description: 123\nmerge: {}",
        "description: null\nmerge: {}",
        "i18n: null\nmerge: {}",
        "i18n: {en: {description: null}}\nmerge: {}",
        "i18n: {en-x: {name: Invalid}}\nmerge: {}",
        "i18n:\n  bad_tag:\n    name: Bad\nmerge: {}",
        "rules: []",
        "merge: null",
        "merge: []",
        "merge: {1: value}",
        "merge: {ipv6: true, ipv6: false}",
        "merge: !custom {}",
        "merge: {}\n---\nmerge: {}",
        "merge: {}\njs: null",
        "js: {}",
        "js: {source: ''}",
        "js: {source: '  '}",
        "js: {source: 123}",
        "js: {url: https://example.test/script}",
    ] {
        let failed = call(
            SOURCE,
            json!([
                document("valid", "merge: {ipv6: false}"),
                document("invalid", text)
            ]),
        );
        assert_eq!(failed["success"], false, "{text}: {failed}");
        assert!(
            failed["data"].is_null() && failed["error"].as_str().unwrap().contains("[invalid]"),
            "{failed}"
        );
    }
    let failed = call(
        SOURCE,
        json!([document(
            "mixed",
            "merge: {ipv6: true}\njs: {source: 'function main(c){throw new Error(\"private-message\");}'}"
        )]),
    );
    assert!(
        failed["data"].is_null()
            && failed["error"]
                .as_str()
                .unwrap()
                .contains("[mixed.js.source]")
    );
    assert!(!failed.to_string().contains("private-message"));

    let anchored = document(
        "anchors",
        "name: &label Document\nmerge:\n  js: {source: data}\n  first: &values {label: *label}\n  second: {<<: *values, more: true}",
    );
    let out = candidate(SOURCE, json!([anchored]));
    assert_eq!(out["second"]["label"], "Document");
    assert_eq!(out["js"]["source"], "data");

    // Unknown fields at root and inside js are ignored; optional description and i18n are accepted.
    let tolerant = document(
        "tolerant",
        "name: Direct Private\ndescription: Route private traffic directly\nversion: 1\ni18n:\n  zh-CN:\n    name: 私网直连\n    description: 私网直连规则\n    extra: true\nmerge:\n  ipv6: true\njs:\n  source: 'function main(c){return c;}'\n  extra-js-meta: ignored\n",
    );
    let out = candidate(SOURCE, json!([tolerant]));
    assert_eq!(out["ipv6"], true);
}

#[test]
fn whole_documents_and_decoded_scripts_obey_shared_limits() {
    let identity = "function main(c){return c;}";
    let mixed = |i| {
        document(
            &format!("doc{i}"),
            &format!("merge: {{}}\njs: {{source: '{identity}'}}"),
        )
    };
    let half: Vec<_> = (0..16).map(mixed).collect();
    let rest: Vec<_> = (16..32).map(mixed).collect();
    let global = json!({"subscriptions":half});
    let profile = json!({"local":rest});
    assert_eq!(
        scoped(SOURCE, global.clone(), profile.clone())["data"]["configYaml"],
        SOURCE
    );
    let failure = scoped(
        SOURCE,
        global,
        json!({"local":profile["local"], "subscriptions":[document("extra","merge: {}")]}),
    );
    assert!(
        failure["data"].is_null() && failure["error"].as_str().unwrap().contains("64 steps"),
        "{failure}"
    );
    let repeated = document("same", "merge: {}");
    assert_eq!(
        scoped(
            SOURCE,
            json!({"local":[repeated]}),
            json!({"subscriptions":[repeated]})
        )["success"],
        false
    );

    let prefix = "merge: {}\n#";
    let mut exact_document = format!("{prefix}{}", "x".repeat(super::MAX_DOCUMENT - prefix.len()));
    assert_eq!(
        call(SOURCE, json!([document("large", &exact_document)]))["data"]["configYaml"],
        SOURCE
    );
    exact_document.push('x');
    assert_eq!(
        call(SOURCE, json!([document("large", &exact_document)]))["success"],
        false
    );
    let prefix = format!("{identity}//");
    let mut exact_script = format!("{prefix}{}", "x".repeat(super::MAX_SCRIPT - prefix.len()));
    assert_eq!(
        call(SOURCE, json!([js("limit", &exact_script)]))["data"]["configYaml"],
        SOURCE
    );
    exact_script.push('界');
    let rejected = call(SOURCE, json!([js("limit", &exact_script)]));
    assert!(
        rejected["error"].as_str().unwrap().contains("64 KiB"),
        "{rejected}"
    );
}

#[test]
fn invoke_requires_documents_and_object_shaped_scopes() {
    for extra in [
        json!({"steps": []}),
        json!({"globalOverrides":null}),
        json!({"profileOverrides":[]}),
        json!({"globalOverrides":{"unknown":[]}}),
        json!({"globalOverrides":{"local":{}}}),
        json!({"globalOverrides":{"local":[["id","merge: {}"]]}}),
        json!({"profileOverrides":{"subscriptions":[{"id":"old","format":"yaml","text":"rules: []"}]}}),
    ] {
        let mut payload = json!({"sourceYaml":SOURCE,"profileName":"Home"});
        payload
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(
            invoke(json!({"method":"composeConfig", "payload":payload}))["success"],
            false
        );
    }
}

#[test]
fn ordered_forward_references_and_runtime_validation() {
    let res = call(
        SOURCE,
        json!([
            yaml(
                "routes",
                "rules: ['DOMAIN,home.example,Residential']\nproxy-groups: [{name: Preferred, type: fallback, proxies: [Mine, Sub], url: 'https://example.test', interval: 300}]"
            ),
            js(
                "edit",
                "function main(c, name){ if(name !== 'Home') throw new Error('wrong'); const matches=c.proxies.filter(p => /^Sub/.test(p.name)); c.rules[c.rules.length-1]='MATCH,Preferred'; c.hosts={'test.local':'127.0.0.1'}; if(matches.length !== 1) throw new Error('filter'); return c; }"
            ),
            yaml(
                "nodes",
                "proxies: [{name: Mine, type: direct}, {name: Residential, type: socks5, server: example.test, port: 1080, dialer-proxy: Sub}]\nrules: ['DOMAIN,first.example,DIRECT']"
            )
        ]),
    );
    assert_eq!(res["success"], true, "{res}");
    let out = res["data"]["configYaml"].as_str().unwrap();
    let data: serde_yaml_ng::Value = serde_yaml_ng::from_str(out).unwrap();
    assert_eq!(data["rules"][0], "DOMAIN,first.example,DIRECT");
    assert_eq!(data["rules"][1], "DOMAIN,home.example,Residential");
    assert_eq!(data["rules"][2], "MATCH,Preferred");
    assert_eq!(data["hosts"]["test.local"], "127.0.0.1");
    assert_eq!(data["mixed-port"], 7890);
    assert!(crate::config::Config::parse_yaml(out.as_bytes()).is_ok());
}
#[test]
fn no_op_preserves_bytes_dns_order_and_explicit_empty_values() {
    let source = "# keep\ndns: {nameserver-policy: {'z.example': 1.1.1.1, 'a.example': 8.8.8.8}, nameserver: [1.1.1.1]}\nhosts: {x.test: 127.0.0.1}\n";
    let res = call(
        source,
        json!([
            document("empty", "# identity\nmerge: {}"),
            js("identity", "function main(c){return c;}")
        ]),
    );
    assert_eq!(res["data"]["configYaml"], source, "{res}");
    let res = call(
        source,
        json!([yaml("dns", "dns: {nameserver: []}\nhosts: {}")]),
    );
    let out = res["data"]["configYaml"].as_str().unwrap();
    assert!(out.find("z.example") < out.find("a.example"));
    assert!(out.contains("nameserver: []") && out.contains("hosts: {}"));
}
#[test]
fn failure_has_step_no_candidate_and_no_secret() {
    for (source, steps) in [
        (
            SOURCE,
            json!([yaml("bad", "proxies: [{name: Sub, type: direct}]")]),
        ),
        (SOURCE, json!([yaml("bad", "rules: ['MATCH,missing']")])),
        (
            SOURCE,
            json!([yaml(
                "bad",
                "proxies: [{name: A, type: socks5, dialer-proxy: B}]\nproxy-groups: [{name: B, type: select, proxies: [A]}]"
            )]),
        ),
        (SOURCE, json!([yaml("bad", "dns: {nameserver: true}")])),
        (
            SOURCE,
            json!([js("bad", "function main(c){c.rules={};return c;}")]),
        ),
        (SOURCE, json!([js("bad", "function main(c){return [];}")])),
        (
            SOURCE,
            json!([js("bad", "async function main(c){return c;}")]),
        ),
        (
            SOURCE,
            json!([js("bad", "function main(c){c.hosts=c;return c;}")]),
        ),
        (
            SOURCE,
            json!([js("bad", "function main(c){delete c.proxies[0];return c;}")]),
        ),
        (
            SOURCE,
            json!([js(
                "bad",
                "function main(c){c.extra={'<<':{value:true}};return c;}"
            )]),
        ),
        (
            SOURCE,
            json!([js(
                "bad",
                "function main(c){throw new Error('private-secret');}"
            )]),
        ),
        (
            "future: 9007199254740993\n",
            json!([js("bad", "function main(c){return c;}")]),
        ),
    ] {
        let res = call(source, steps);
        assert_eq!(res["success"], false, "{res}");
        assert!(res["data"].is_null());
        assert!(
            res["error"]
                .as_str()
                .unwrap()
                .starts_with("composeConfig [bad."),
            "{res}"
        );
        assert!(!res.to_string().contains("private-secret"));
    }
}
#[test]
fn timeout_unwinds_before_next_request() {
    let start = std::time::Instant::now();
    let res = call(
        SOURCE,
        json!([js("loop", "function main(c){while(true){} return c;}")]),
    );
    assert!(
        res["error"].as_str().unwrap().contains("timed out"),
        "{res}"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    let res = call(SOURCE, json!([js("ok", "function main(c){return c;}")]));
    assert_eq!(res["data"]["configYaml"], SOURCE);
}

#[test]
fn boundaries_and_cross_step_diagnostics() {
    let wrong = json!({"method":"composeConfig","instanceId":"1","payload":{"sourceYaml":"{}","profileName":"Home"}});
    let res: Value =
        serde_json::from_slice(&invoke_bytes(&serde_json::to_vec(&wrong).unwrap())).unwrap();
    assert_eq!(res["success"], false);
    let bad = call(
        SOURCE,
        json!([
            yaml("first", "proxies: [{name: Mine, type: direct}]"),
            yaml("second", "proxy-groups: [{name: Mine, type: select}]")
        ]),
    );
    let msg = bad["error"].as_str().unwrap();
    assert!(
        msg.contains("[second.merge]") && msg.contains("first.merge"),
        "{bad}"
    );
    for steps in [
        vec![yaml("id", "{}"); 65],
        vec![
            yaml("same", "{}"),
            js("same", "function main(c){return c;}"),
        ],
    ] {
        assert_eq!(call(SOURCE, json!(steps))["success"], false);
    }
    assert_eq!(
        call(
            SOURCE,
            json!([yaml(
                "unknown",
                "proxy-groups: [{name: group1,type: missing}]"
            )])
        )["success"],
        false
    );
    let result = candidate(
        "dns: {enhanced-mode: fake-ip, nameserver: [8.8.8.8]}\n",
        json!([js("clear", "function main(c){c.dns={};return c;}")]),
    );
    assert!(result["dns"].as_mapping().unwrap().is_empty());
}

#[test]
fn untouched_source_compatibility_and_dns_policy_order() {
    let source = "proxy-groups: [{name: source-group, type: select, proxies: [absent, DIRECT]}]\nrules: ['MATCH,DIRECT']\n";
    let result = call(
        source,
        json!([yaml("new", "rules: ['DOMAIN,local.example,DIRECT']")]),
    );
    assert_eq!(result["success"], true, "{result}");
    let source = "dns: {nameserver-policy: {a: 1.1.1.1, z: 8.8.8.8}}\n";
    let result = call(
        source,
        json!([js(
            "sort",
            "function main(c){ c.dns['nameserver-policy']={z:'8.8.8.8',a:'1.1.1.1'}; return c; }"
        )]),
    );
    let yaml = result["data"]["configYaml"].as_str().unwrap();
    assert!(yaml.find("z:").unwrap() < yaml.find("a:").unwrap());
}

#[test]
fn ordinary_object_and_array_spread_and_for_of() {
    let step = js(
        "spread",
        "function main(c) {const tags=[]; for(const node of c.proxies){tags.push(node.name);} if(tags[0]!=='Sub') throw new Error('no node'); return {...c,rules:['DOMAIN,first.example,DIRECT',...c.rules]}; }",
    );
    let result = call(SOURCE, json!([step]));
    let out = result["data"]["configYaml"].as_str().unwrap();
    assert!(out.find("DOMAIN,first.example,DIRECT").unwrap() < out.find("MATCH,Sub").unwrap());
}

#[test]
fn identity_cannot_reorder_numeric_dns_selectors() {
    let source = "dns: {nameserver-policy: {z: 1.1.1.1, '1': 8.8.8.8}}\n";
    assert_eq!(call(source, json!([]))["data"]["configYaml"], source);
    let res = call(
        source,
        json!([js("ordered", "function main(c){return c;}")]),
    );
    assert!(res["error"].as_str().unwrap().contains("mapping order"));
}

#[test]
fn mixed_steps_edit_the_whole_configuration_and_preserve_additive_sections() {
    let source = r#"
mode: rule
future: {nested: {keep: 1, drop: true}, list: [old], scalar: old}
hosts: {old.example: 127.0.0.1}
dns: {fallback-filter: {geoip: true, geoip-code: CN}, nameserver: [1.1.1.1]}
proxy-providers: {subscription: {type: inline, payload: [{name: Upstream, type: direct}]}}
proxies: [{name: Original, type: direct}]
rules: ['MATCH,DIRECT']
"#;
    let result = candidate(
        source,
        json!([
            yaml(
                "first",
                r#"
future: {nested: {added: 2}, list: [new], scalar: {value: 3}}
proxy-providers: {subscription: {interval: 300}}
dns: {fallback-filter: {geoip: false}}
hosts: {}
proxy-groups: [{name: Preferred, type: select, proxies: [Mine], use: [subscription]}]
rules: ['DOMAIN,first.example,Preferred']
"#
            ),
            js(
                "middle",
                r#"function main(c) {
            if (c.future.list.length !== 1 || c.future.list[0] !== 'new' || c.future.scalar.value !== 3) throw new Error('merge');
            delete c.future.nested.drop;
            delete c['mode'];
            c.future.list = [];
            c.future.fromScript = true;
            c['log-level'] = 'warning';
            c.rules.unshift('DOMAIN,middle.example,Upstream');
            return c;
        }"#
            ),
            yaml(
                "last",
                r#"
future: {nested: {added: false}, scalar: null}
proxies: [{name: Mine, type: direct}]
rules: ['DOMAIN,last.example,Mine']
"#
            )
        ]),
    );
    assert!(result.get("mode").is_none());
    assert_eq!(result["log-level"], "warning");
    assert_eq!(
        serde_json::to_value(&result["future"]).unwrap(),
        json!({
            "nested": {"keep": 1, "added": false}, "list": [], "scalar": null, "fromScript": true
        })
    );
    assert_eq!(
        serde_json::to_value(&result["dns"]).unwrap(),
        json!({
            "fallback-filter": {"geoip": false}, "nameserver": ["1.1.1.1"]
        })
    );
    assert!(result["hosts"].as_mapping().unwrap().is_empty());
    assert_eq!(
        result["proxy-providers"]["subscription"]["payload"][0]["name"],
        "Upstream"
    );
    assert_eq!(result["proxy-providers"]["subscription"]["interval"], 300);
    assert_eq!(result["proxies"][0]["name"], "Original");
    assert_eq!(result["proxies"][1]["name"], "Mine");
    assert_eq!(result["proxy-groups"][0]["proxies"][0], "Mine");
    assert_eq!(
        serde_json::to_value(&result["rules"]).unwrap(),
        json!([
            "DOMAIN,last.example,Mine",
            "DOMAIN,middle.example,Upstream",
            "DOMAIN,first.example,Preferred",
            "MATCH,DIRECT"
        ])
    );
    let final_yaml = serde_yaml_ng::to_string(&result).unwrap();
    assert!(crate::config::Config::parse_yaml(final_yaml.as_bytes()).is_ok());
}

#[test]
fn script_return_replaces_the_root_and_later_yaml_can_restore_fields() {
    let result = candidate(
        SOURCE,
        json!([
            js(
                "replace",
                "function main(c){return {ipv6:false, rules:['MATCH,DIRECT']};}"
            ),
            yaml("patch", "profile: {store-selected: false}\nipv6: true")
        ]),
    );
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        json!({
            "ipv6": true, "rules": ["MATCH,DIRECT"], "profile": {"store-selected": false}
        })
    );
}

#[test]
fn yaml_and_js_preserve_exact_numeric_values() {
    let result = candidate(
        "extra: {big: 9007199254740993, value: 1.0}\n",
        json!([yaml("replace", "extra: {big: 9007199254740992.0}")]),
    );
    assert!(result["extra"]["big"].as_f64() == Some(9007199254740992.0));
    assert!(result["extra"]["big"].is_f64());
    let source = "# typed numbers\nextra: {value: 1.0, values: [2.0]}\n";
    let identity = call(source, json!([js("id", "function main(c){return c;}")]));
    assert_eq!(identity["data"]["configYaml"], source);
    let result = candidate(
        source,
        json!([js("edit", "function main(c){c.extra.edit=true;return c;}")]),
    );
    assert!(result["extra"]["value"].is_f64() && result["extra"]["values"][0].is_f64());
    let changed = candidate(source, json!([yaml("int", "extra: {value: 1}")]));
    assert!(!changed["extra"]["value"].is_f64());
}

#[test]
fn offline_projection_checks_rule_syntax_and_defers_external_provider_node_names() {
    let source = "proxy-providers: {feed: {type: file, path: unavailable-at-compose.yaml}}\nrules: ['MATCH,DIRECT']";
    let output = candidate(
        source,
        json!([
            yaml(
                "nodes",
                "proxies: [{name: Exit, type: socks5, server: home.example, port: 1080, dialer-proxy: Remote}]"
            ),
            js(
                "rules",
                "function main(c){c.rules.unshift('DOMAIN,work.example,Remote');return c;}"
            )
        ]),
    );
    assert_eq!(output["rules"][0], "DOMAIN,work.example,Remote");
    for rule in ["UNKNOWN,v,Remote", "RULE-SET,missing,Remote"] {
        let response = call(
            source,
            json!([yaml("broken", &format!("rules: ['{rule}']"))]),
        );
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("[broken.merge]"),
            "{response}"
        );
    }
    let inline = "proxy-providers: {feed: {type: inline, payload: [{name: Remote, type: direct}]}}\nrules: ['MATCH,Remote']";
    let missing = call(
        inline,
        json!([js(
            "remove",
            "function main(c){delete c['proxy-providers'];return c;}"
        )]),
    );
    assert!(
        missing["error"]
            .as_str()
            .unwrap()
            .contains("[remove.js.source]"),
        "{missing}"
    );
    let missing = call(inline, json!([yaml("broken", "rules: ['MATCH,Absent']")]));
    assert!(
        missing["error"]
            .as_str()
            .unwrap()
            .contains("[broken.merge]"),
        "{missing}"
    );
}

#[test]
fn host_writes_tun_after_all_overrides_before_runtime_validation() {
    let mut result = candidate(
        SOURCE,
        json!([
            yaml("tun", "tun: {enable: true, mtu: 1400}"),
            js(
                "change",
                "function main(c){c.tun.mtu=1; c.tun['file-descriptor']=-1; c['log-level']='info'; return c;}"
            )
        ]),
    );
    let validate = |document: &serde_yaml_ng::Value| {
        invoke(
            json!({"method": "validateConfig", "payload": {"configYaml": serde_yaml_ng::to_string(document).unwrap()}}),
        )
    };
    assert_eq!(result["tun"]["mtu"], 1);
    assert_eq!(validate(&result)["success"], false);
    result["tun"]["mtu"] = 1500.into();
    result["tun"]["file-descriptor"] = 23.into();
    result["tun"]["auto-route"] = false.into();
    let response = validate(&result);
    assert_eq!(response["success"], true, "{response}");
    assert_eq!(result["log-level"], "info");
    result.as_mapping_mut().unwrap().shift_remove("tun");
    assert_eq!(validate(&result)["success"], true);
}

#[test]
fn proxy_provider_order_and_group_references_survive_script_edits() {
    let source = "proxy-providers: {a: {type: inline}, b: {type: inline}}\nproxy-groups: [{name: All, type: select, use: [a, b]}]";
    let reverse = js(
        "reverse",
        "function main(c){const p=c['proxy-providers'];c['proxy-providers']={b:p.b,a:p.a};return c;}",
    );
    let result = candidate(source, json!([reverse]));
    let names: Vec<_> = result["proxy-providers"]
        .as_mapping()
        .unwrap()
        .keys()
        .map(|k| k.as_str().unwrap())
        .collect();
    assert_eq!(names, ["b", "a"]);
    let remove = js(
        "remove",
        "function main(c){delete c['proxy-providers'].a;return c;}",
    );
    let failure = call(source, json!([remove]));
    assert!(
        failure["error"]
            .as_str()
            .unwrap()
            .contains("[remove.js.source]")
    );
    let restored = candidate(
        source,
        json!([
            remove,
            yaml("restore", "proxy-providers: {a: {type: inline}}")
        ]),
    );
    assert_eq!(restored["proxy-providers"]["a"]["type"], "inline");
}

#[test]
fn inherited_provider_targets_survive_and_removal_checks_remaining_rules() {
    let source = "proxy-providers: {p: {type: inline, payload: [{name: from-provider, type: direct}]}}\nrules: ['MATCH,from-provider']\n";
    let result = call(
        source,
        json!([yaml("local", "rules: ['DOMAIN,local.example,DIRECT']")]),
    );
    assert_eq!(result["success"], true, "{result}");
    assert!(
        crate::config::Config::parse_yaml(
            result["data"]["configYaml"].as_str().unwrap().as_bytes()
        )
        .is_ok()
    );
    let bad = call(
        SOURCE,
        json!([js("remove", "function main(c){c.proxies=[];return c;}")]),
    );
    assert_eq!(bad["success"], false);
    assert!(
        bad["error"]
            .as_str()
            .unwrap()
            .contains("[remove.js.source]")
    );
}

#[test]
fn sub_rules_references_edits_and_call_graph_are_checked_during_composition() {
    let source = concat!(
        "proxies: [{name: Exit, type: direct}]\n",
        "rule-providers: {ads: {type: inline, behavior: domain, payload: ['ad.example']}}\n",
        "sub-rules:\n",
        "  nested: ['RULE-SET,ads,Exit', 'MATCH,Exit']\n",
        "  outer: ['SUB-RULE,(DOMAIN,inner.example),nested']\n",
        "rules: ['SUB-RULE,(DOMAIN,example.com),outer', 'MATCH,DIRECT']\n",
    );

    // Removing a proxy referenced only inside sub-rules must fail composition.
    let removed_proxy = call(
        source,
        json!([js("drop-proxy", "function main(c){c.proxies=[];return c;}")]),
    );
    assert_eq!(removed_proxy["success"], false, "{removed_proxy}");
    assert!(
        removed_proxy["error"]
            .as_str()
            .unwrap()
            .contains("[drop-proxy.js.source]"),
        "{removed_proxy}"
    );
    assert!(
        removed_proxy["error"]
            .as_str()
            .unwrap()
            .contains("sub-rules.nested[0]"),
        "{removed_proxy}"
    );

    // Removing a rule-provider referenced only inside sub-rules must fail composition.
    let removed_provider = call(
        source,
        json!([js(
            "drop-provider",
            "function main(c){delete c['rule-providers'].ads;return c;}"
        )]),
    );
    assert_eq!(removed_provider["success"], false, "{removed_provider}");
    assert!(
        removed_provider["error"]
            .as_str()
            .unwrap()
            .contains("[drop-provider.js.source]"),
        "{removed_provider}"
    );

    // Removing a sub-rule program referenced by another sub-rule or top-level rule must fail.
    let removed_program = call(
        source,
        json!([js(
            "drop-sub",
            "function main(c){delete c['sub-rules'].nested;return c;}"
        )]),
    );
    assert_eq!(removed_program["success"], false, "{removed_program}");
    assert!(
        removed_program["error"]
            .as_str()
            .unwrap()
            .contains("[drop-sub.js.source]"),
        "{removed_program}"
    );

    // Editing sub-rules via merge or JS alone must trigger reference checks.
    let broken_merge = call(
        source,
        json!([yaml("bad-sub", "sub-rules: {nested: ['MATCH,Missing']}")]),
    );
    assert_eq!(broken_merge["success"], false, "{broken_merge}");
    assert!(
        broken_merge["error"]
            .as_str()
            .unwrap()
            .contains("[bad-sub.merge]"),
        "{broken_merge}"
    );

    let broken_js = call(
        source,
        json!([js(
            "bad-sub-js",
            "function main(c){c['sub-rules'].nested=['MATCH,Missing'];return c;}"
        )]),
    );
    assert_eq!(broken_js["success"], false, "{broken_js}");
    assert!(
        broken_js["error"]
            .as_str()
            .unwrap()
            .contains("[bad-sub-js.js.source]"),
        "{broken_js}"
    );

    // Introducing a cycle through an untouched source sub-rule must fail composition.
    let cycle = call(
        source,
        json!([js(
            "cycle",
            "function main(c){c['sub-rules'].nested=['SUB-RULE,(DOMAIN,loop.example),outer'];return c;}"
        )]),
    );
    assert_eq!(cycle["success"], false, "{cycle}");
    assert!(
        cycle["error"]
            .as_str()
            .unwrap()
            .contains("[cycle.js.source]"),
        "{cycle}"
    );

    // Valid sub-rule edits succeed and pass full runtime configuration validation.
    let valid = call(
        source,
        json!([yaml(
            "valid-sub",
            "proxies: [{name: Alt, type: direct}]\nsub-rules: {nested: ['MATCH,Alt']}"
        )]),
    );
    assert_eq!(valid["success"], true, "{valid}");
    assert!(
        crate::config::Config::parse_yaml(valid["data"]["configYaml"].as_str().unwrap().as_bytes())
            .is_ok()
    );
}

#[test]
fn omitted_unsupported_source_proxies_do_not_trigger_composition_cycles() {
    let source = concat!(
        "proxies:\n",
        "  - {name: LegacySelf, type: unsupported, dialer-proxy: LegacySelf}\n",
        "  - {name: LegacyGroup, type: unsupported, dialer-proxy: Pool}\n",
        "proxy-groups:\n",
        "  - {name: Pool, type: select, proxies: [LegacyGroup, DIRECT]}\n",
        "rules: ['MATCH,Pool']\n",
    );
    let result = call(
        source,
        json!([yaml("rule", "rules: ['DOMAIN,example.com,DIRECT']")]),
    );
    assert_eq!(result["success"], true, "{result}");
    assert!(
        crate::config::Config::parse_yaml(
            result["data"]["configYaml"].as_str().unwrap().as_bytes()
        )
        .is_ok()
    );

    // Override-declared targets still cannot depend on an omitted unsupported proxy.
    let bad = call(
        source,
        json!([yaml(
            "bad-group",
            "proxy-groups: [{name: Custom, type: select, proxies: [LegacySelf]}]"
        )]),
    );
    assert_eq!(bad["success"], false, "{bad}");
    assert!(
        bad["error"].as_str().unwrap().contains("[bad-group.merge]"),
        "{bad}"
    );
}

#[test]
fn node_only_yaml_synthesizes_groups_match_redir_host_dns_and_sniffer() {
    let source = concat!(
        "proxies:\n",
        "  - {name: HK-01, type: socks5, server: 192.0.2.1, port: 1080}\n",
        "  - {name: JP-01, type: socks5, server: 192.0.2.2, port: 1080}\n",
        "  - {name: Legacy, type: unsupported-proto, server: 192.0.2.3, port: 1080}\n",
    );
    let res = invoke(json!({"method": "composeConfig", "payload": {
        "sourceYaml": source, "profileName": "Airport"
    }}));
    assert_eq!(res["success"], true, "{res}");
    let yaml_out = res["data"]["configYaml"].as_str().unwrap();
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(yaml_out).unwrap();
    assert_eq!(parsed["mode"], "rule");
    assert_eq!(parsed["proxy-groups"][0]["name"], "PROXY");
    assert_eq!(parsed["proxy-groups"][0]["type"], "select");
    assert_eq!(
        serde_json::to_value(&parsed["proxy-groups"][0]["proxies"]).unwrap(),
        json!(["AUTO", "HK-01", "JP-01", "DIRECT"])
    );
    assert_eq!(parsed["proxy-groups"][1]["name"], "AUTO");
    assert_eq!(parsed["proxy-groups"][1]["type"], "url-test");
    assert_eq!(
        serde_json::to_value(&parsed["proxy-groups"][1]["proxies"]).unwrap(),
        json!(["HK-01", "JP-01"])
    );
    assert_eq!(
        serde_json::to_value(&parsed["rules"]).unwrap(),
        json!(["MATCH,PROXY"])
    );
    assert_eq!(parsed["dns"]["enable"], true);
    assert_eq!(parsed["dns"]["enhanced-mode"], "redir-host");
    assert_eq!(parsed["dns"]["respect-rules"], true);
    assert_eq!(
        serde_json::to_value(&parsed["dns"]["default-nameserver"]).unwrap(),
        json!(["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"])
    );
    assert_eq!(
        serde_json::to_value(&parsed["dns"]["nameserver"]).unwrap(),
        json!(["https://doh.pub/dns-query", "tls://223.5.5.5:853"])
    );
    assert_eq!(parsed["sniffer"]["enable"], true);
    assert!(
        parsed["sniffer"]["sniff"]["HTTP"]
            .get("override-destination")
            .is_none()
    );
    assert!(parsed["proxy-groups"][1].get("url").is_none());
    assert!(parsed["proxy-groups"][1].get("tolerance").is_none());
    let cfg = crate::config::Config::parse_yaml(yaml_out.as_bytes()).expect("valid Core config");
    assert!(cfg.dns.enable);
    assert!(!cfg.dns.fake_ip.enabled);
    assert!(cfg.sniffer.enable);
    assert_eq!(cfg.proxy_groups[1].tolerance, 0);
    assert_eq!(cfg.rules.len(), 1);

    // Single routable node skips AUTO and builds only PROXY.
    let single = "proxies:\n  - {name: Solo, type: socks5, server: 192.0.2.1, port: 1080}\n";
    let res_single = invoke(json!({"method": "composeConfig", "payload": {
        "sourceYaml": single, "profileName": "Solo"
    }}));
    assert_eq!(res_single["success"], true, "{res_single}");
    let out_single = res_single["data"]["configYaml"].as_str().unwrap();
    let parsed_single: serde_yaml_ng::Value = serde_yaml_ng::from_str(out_single).unwrap();
    assert_eq!(
        parsed_single["proxy-groups"].as_sequence().unwrap().len(),
        1
    );
    assert_eq!(
        serde_json::to_value(&parsed_single["proxy-groups"][0]["proxies"]).unwrap(),
        json!(["Solo", "DIRECT"])
    );
    assert!(crate::config::Config::parse_yaml(out_single.as_bytes()).is_ok());

    // Empty {} standalone preflight and explicit-rules sources stay byte-identical.
    let empty_doc = invoke(json!({"method": "composeConfig", "payload": {
        "sourceYaml": "{}\n", "profileName": ""
    }}));
    assert_eq!(empty_doc["data"]["configYaml"], "{}\n");
}

#[test]
fn node_only_uri_and_base64_subscriptions_normalize_and_compose_with_smart_overrides() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // Include a colon-space inside the fragment (`#HK: 01`) to verify URI sniffing beats YAML parsing.
    let uri_list = "socks5://192.0.2.10:1080#HK%3A%2001\nsocks5://192.0.2.11:1080#JP-01\n";
    let b64 = format!("  {}\n", STANDARD.encode(uri_list));
    let smart_override = document(
        "smart-override",
        concat!(
            "name: Smart Override\n",
            "merge:\n",
            "  rules:\n",
            "    - DOMAIN-SUFFIX,work.example,PASS\n",
            "    - GEOSITE,CN,DIRECT\n",
            "    - GEOIP,CN,DIRECT,no-resolve\n",
            "  dns:\n",
            "    direct-nameserver:\n",
            "      - 223.5.5.5\n",
            "      - 119.29.29.29\n",
        ),
    );

    for raw in [uri_list, b64.as_str()] {
        let res = scoped(raw, json!({"subscriptions": [smart_override]}), json!({}));
        assert_eq!(res["success"], true, "{res}");
        let out = res["data"]["configYaml"].as_str().unwrap();
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(out).unwrap();
        assert_eq!(parsed["proxies"].as_sequence().unwrap().len(), 2);
        assert_eq!(parsed["proxies"][0]["name"], "HK: 01");
        assert_eq!(
            serde_json::to_value(&parsed["rules"]).unwrap(),
            json!([
                "DOMAIN-SUFFIX,work.example,PASS",
                "GEOSITE,CN,DIRECT",
                "GEOIP,CN,DIRECT,no-resolve",
                "MATCH,PROXY"
            ])
        );
        assert_eq!(parsed["dns"]["enable"], true);
        assert_eq!(parsed["dns"]["enhanced-mode"], "redir-host");
        assert_eq!(parsed["dns"]["respect-rules"], true);
        assert_eq!(
            serde_json::to_value(&parsed["dns"]["direct-nameserver"]).unwrap(),
            json!(["223.5.5.5", "119.29.29.29"])
        );
        let cfg = crate::config::Config::parse_yaml(out.as_bytes()).expect("valid Core config");
        assert!(cfg.dns.enable);
        assert!(!cfg.dns.fake_ip.enabled);
    }
}

#[test]
fn node_only_defaults_preserve_explicit_dns_sniffer_handle_providers_and_avoid_name_collisions() {
    // Explicit dns/sniffer in a node-only YAML are preserved, and name collisions with PROXY/AUTO are avoided.
    let source = concat!(
        "proxies:\n",
        "  - {name: PROXY, type: socks5, server: 192.0.2.1, port: 1080}\n",
        "  - {name: AUTO, type: socks5, server: 192.0.2.2, port: 1080}\n",
        "dns:\n",
        "  enable: false\n",
        "sniffer:\n",
        "  enable: false\n",
    );
    let res = scoped(
        source,
        json!({}),
        json!({"local": [yaml("user-group", "proxy-groups: [{name: Vole-PROXY, type: select, proxies: [PROXY]}]")]}),
    );
    assert_eq!(res["success"], true, "{res}");
    let out = res["data"]["configYaml"].as_str().unwrap();
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(out).unwrap();
    assert_eq!(parsed["dns"]["enable"], false);
    assert_eq!(parsed["sniffer"]["enable"], false);
    assert_eq!(parsed["proxy-groups"][0]["name"], "Vole-PROXY-2");
    assert_eq!(parsed["proxy-groups"][1]["name"], "Vole-AUTO");
    assert_eq!(parsed["rules"][0], "MATCH,Vole-PROXY-2");
    assert!(crate::config::Config::parse_yaml(out.as_bytes()).is_ok());

    // Provider-only source gets include-all-providers without overriding empty-fallback/url/tolerance.
    let provider_only = concat!(
        "proxy-providers:\n",
        "  airport:\n",
        "    type: http\n",
        "    url: https://example.invalid/nodes.txt\n",
        "    interval: 3600\n",
        "dns: {}\n",
        "sniffer: {}\n",
    );
    let prov_res = scoped(
        provider_only,
        json!({}),
        json!({"local": [yaml("disable-override", "sniffer: {override-destination: false}")]}),
    );
    assert_eq!(prov_res["success"], true, "{prov_res}");
    let prov_out = prov_res["data"]["configYaml"].as_str().unwrap();
    let prov_parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(prov_out).unwrap();
    assert_eq!(
        prov_parsed["proxy-groups"][0]["include-all-providers"],
        true
    );
    assert_eq!(
        prov_parsed["proxy-groups"][1]["include-all-providers"],
        true
    );
    assert!(
        prov_parsed["proxy-groups"][1]
            .get("empty-fallback")
            .is_none()
    );
    assert!(prov_parsed["proxy-groups"][1].get("url").is_none());
    assert!(prov_parsed["proxy-groups"][1].get("tolerance").is_none());
    assert_eq!(prov_parsed["dns"]["enable"], true);
    assert_eq!(prov_parsed["sniffer"]["enable"], true);
    assert_eq!(prov_parsed["sniffer"]["override-destination"], false);
    assert!(
        prov_parsed["sniffer"]["sniff"]["HTTP"]
            .get("override-destination")
            .is_none()
    );
    assert_eq!(prov_parsed["rules"][0], "MATCH,PROXY");
    let prov_cfg = crate::config::Config::parse_yaml(prov_out.as_bytes()).unwrap();
    assert!(prov_cfg.sniffer.enable);
    assert!(!prov_cfg.sniffer.http_override);
    assert!(!prov_cfg.sniffer.tls_override);
    assert!(!prov_cfg.sniffer.quic_override);
}
