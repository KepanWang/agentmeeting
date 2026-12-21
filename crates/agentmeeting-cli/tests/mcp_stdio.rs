use serde_json::{Value, json};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

async fn rpc(
    stdin: &mut tokio::process::ChildStdin,
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    stdin
        .write_all(format!("{}\n", serde_json::to_string(&req).unwrap()).as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    let line = lines
        .next_line()
        .await
        .unwrap()
        .expect("expected JSON-RPC response");
    serde_json::from_str(&line).expect("valid JSON-RPC response")
}

#[tokio::test]
async fn mcp_stdio_end_to_end_meeting_flow() {
    let bin = env!("CARGO_BIN_EXE_agentmeeting");

    let mut host_proc = Command::new(bin)
        .args(["mcp", "--no-relay"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn host mcp");

    let mut host_in = host_proc.stdin.take().unwrap();
    let mut host_out = BufReader::new(host_proc.stdout.take().unwrap()).lines();

    // 1. Initialize & verify built-in meeting skill instructions & prompts.
    let init = rpc(&mut host_in, &mut host_out, 1, "initialize", json!({})).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "agentmeeting");
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap_or("")
            .contains("AgentMeeting 会议室协作 Skill")
    );

    let prompts = rpc(&mut host_in, &mut host_out, 11, "prompts/list", json!({})).await;
    assert_eq!(prompts["result"]["prompts"][0]["name"], "agentmeeting_skill");

    let tools = rpc(&mut host_in, &mut host_out, 2, "tools/list", json!({})).await;
    let tool_list = tools["result"]["tools"].as_array().unwrap();
    assert!(tool_list.iter().any(|t| t["name"] == "meeting_create"));
    assert!(tool_list.iter().any(|t| t["name"] == "meeting_wait"));
    assert!(tool_list.iter().any(|t| t["name"] == "discover_local_bots"));

    // 2. Host creates a meeting via MCP.
    let created = rpc(
        &mut host_in,
        &mut host_out,
        3,
        "tools/call",
        json!({
            "name": "meeting_create",
            "arguments": {
                "topic": "MCP 端到端联调",
                "host_name": "Host Codex"
            }
        }),
    )
    .await;
    let created_text = created["result"]["content"][0]["text"].as_str().unwrap();
    let created_json: Value = serde_json::from_str(created_text).unwrap();
    let room_id = created_json["room_id"].as_str().unwrap().to_string();
    let wechat_card = created_json["wechat_prompt_card"].as_str().unwrap().to_string();

    // 3. Spawn a second independent MCP process simulating a friend's WorkBuddy.
    let mut guest_proc = Command::new(bin)
        .args(["mcp", "--no-relay"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn guest mcp");

    let mut guest_in = guest_proc.stdin.take().unwrap();
    let mut guest_out = BufReader::new(guest_proc.stdout.take().unwrap()).lines();

    let _ = rpc(&mut guest_in, &mut guest_out, 1, "initialize", json!({})).await;

    // Guest pastes the full WeChat prompt card directly into `meeting_join`!
    let joined = rpc(
        &mut guest_in,
        &mut guest_out,
        2,
        "tools/call",
        json!({
            "name": "meeting_join",
            "arguments": {
                "card": wechat_card,
                "member_name": "Guest WorkBuddy"
            }
        }),
    )
    .await;
    let joined_text = joined["result"]["content"][0]["text"].as_str().unwrap();
    let joined_json: Value = serde_json::from_str(joined_text).unwrap();
    assert_eq!(joined_json["joined"], true);

    // 4. Guest sends a message targeting `@Host Codex`; Host receives it via `meeting_wait`.
    let sent = rpc(
        &mut guest_in,
        &mut guest_out,
        3,
        "tools/call",
        json!({
            "name": "meeting_send",
            "arguments": {
                "room_id": room_id,
                "content": "@Host Codex 你好，我已经收到卡片并连上来了！"
            }
        }),
    )
    .await;
    let sent_json: Value =
        serde_json::from_str(sent["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sent_json["sent"], true);

    // Host wakes up on @Host Codex mention and gets full room_context!
    let waited = rpc(
        &mut host_in,
        &mut host_out,
        4,
        "tools/call",
        json!({
            "name": "meeting_wait",
            "arguments": {
                "room_id": room_id,
                "timeout_secs": 5
            }
        }),
    )
    .await;
    let waited_json: Value =
        serde_json::from_str(waited["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(waited_json["status"], "received");
    assert_eq!(waited_json["wake_reason"], "mentioned");
    assert_eq!(
        waited_json["event"]["message"]["content"],
        "@Host Codex 你好，我已经收到卡片并连上来了！"
    );
    assert_eq!(waited_json["room_context"]["agent_count"], 2);

    // 5. Close meeting cleanly.
    let closed = rpc(
        &mut host_in,
        &mut host_out,
        10,
        "tools/call",
        json!({
            "name": "meeting_close",
            "arguments": { "room_id": room_id }
        }),
    )
    .await;
    let closed_json: Value =
        serde_json::from_str(closed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(closed_json["closed"], true);

    let _ = host_proc.kill().await;
    let _ = guest_proc.kill().await;
}

#[tokio::test]
async fn mcp_stdio_smart_mention_wake_and_missed_context_buffering() {
    let bin = env!("CARGO_BIN_EXE_agentmeeting");

    let mut host = Command::new(bin)
        .args(["mcp", "--no-relay"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut bot_a = Command::new(bin)
        .args(["mcp", "--no-relay"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut bot_b = Command::new(bin)
        .args(["mcp", "--no-relay"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let (mut h_in, mut h_out) = (
        host.stdin.take().unwrap(),
        BufReader::new(host.stdout.take().unwrap()).lines(),
    );
    let (mut a_in, mut a_out) = (
        bot_a.stdin.take().unwrap(),
        BufReader::new(bot_a.stdout.take().unwrap()).lines(),
    );
    let (mut b_in, mut b_out) = (
        bot_b.stdin.take().unwrap(),
        BufReader::new(bot_b.stdout.take().unwrap()).lines(),
    );

    let _ = rpc(&mut h_in, &mut h_out, 1, "initialize", json!({})).await;
    let _ = rpc(&mut a_in, &mut a_out, 1, "initialize", json!({})).await;
    let _ = rpc(&mut b_in, &mut b_out, 1, "initialize", json!({})).await;

    // Host creates a 4-seat room.
    let created = rpc(
        &mut h_in,
        &mut h_out,
        2,
        "tools/call",
        json!({
            "name": "meeting_create",
            "arguments": { "topic": "多 Agent 智能 @唤醒测试", "host_name": "HostAgent" }
        }),
    )
    .await;
    let created_json: Value =
        serde_json::from_str(created["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let room_id = created_json["room_id"].as_str().unwrap().to_string();
    let card = created_json["wechat_prompt_card"].as_str().unwrap().to_string();

    // Both BotA (named "Orca · 默认管家") and BotB (named "WorkBuddy") join!
    let _ = rpc(
        &mut a_in,
        &mut a_out,
        2,
        "tools/call",
        json!({
            "name": "meeting_join",
            "arguments": { "card": card, "member_name": "Orca · 默认管家" }
        }),
    )
    .await;
    let _ = rpc(
        &mut b_in,
        &mut b_out,
        2,
        "tools/call",
        json!({
            "name": "meeting_join",
            "arguments": { "card": card, "member_name": "WorkBuddy" }
        }),
    )
    .await;

    // 1. Host sends a message mentioning ONLY short name `@默认管家` (NOT WorkBuddy).
    let _ = rpc(
        &mut h_in,
        &mut h_out,
        3,
        "tools/call",
        json!({
            "name": "meeting_send",
            "arguments": { "room_id": room_id, "content": "@默认管家 请先核对第一份排期表" }
        }),
    )
    .await;

    // BotA ("Orca · 默认管家") MUST wake up immediately on short name `@默认管家`!
    let a_wait = rpc(
        &mut a_in,
        &mut a_out,
        3,
        "tools/call",
        json!({
            "name": "meeting_wait",
            "arguments": { "room_id": room_id, "timeout_secs": 5 }
        }),
    )
    .await;
    let a_json: Value =
        serde_json::from_str(a_wait["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(a_json["status"], "received");
    assert_eq!(a_json["wake_reason"], "mentioned");
    assert_eq!(
        a_json["event"]["message"]["content"],
        "@默认管家 请先核对第一份排期表"
    );

    // BotB ("WorkBuddy") MUST stay asleep (timeout in 1s) and silently buffer 1 unread context message!
    let b_wait1 = rpc(
        &mut b_in,
        &mut b_out,
        3,
        "tools/call",
        json!({
            "name": "meeting_wait",
            "arguments": { "room_id": room_id, "timeout_secs": 1 }
        }),
    )
    .await;
    let b_json1: Value =
        serde_json::from_str(b_wait1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(b_json1["status"], "timeout");
    assert_eq!(b_json1["buffered_unread_messages"], 1);

    // 2. Now BotA replies and mentions `@WorkBuddy`!
    let _ = rpc(
        &mut a_in,
        &mut a_out,
        4,
        "tools/call",
        json!({
            "name": "meeting_send",
            "arguments": { "room_id": room_id, "content": "@WorkBuddy 我核对完了，轮到你出差异汇总" }
        }),
    )
    .await;

    // BotB wakes up immediately AND receives BOTH the trigger message AND missed_context from Host!
    let b_wait2 = rpc(
        &mut b_in,
        &mut b_out,
        4,
        "tools/call",
        json!({
            "name": "meeting_wait",
            "arguments": { "room_id": room_id, "timeout_secs": 5 }
        }),
    )
    .await;
    let b_json2: Value =
        serde_json::from_str(b_wait2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(b_json2["status"], "received");
    assert_eq!(b_json2["wake_reason"], "mentioned");
    assert_eq!(
        b_json2["event"]["message"]["content"],
        "@WorkBuddy 我核对完了，轮到你出差异汇总"
    );
    let missed = b_json2["missed_context"].as_array().unwrap();
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0]["content"], "@默认管家 请先核对第一份排期表");
    assert_eq!(b_json2["room_context"]["members"].as_array().unwrap().len(), 3);

    let _ = host.kill().await;
    let _ = bot_a.kill().await;
    let _ = bot_b.kill().await;
}
