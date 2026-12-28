//! Pure Apache-2.0 `FakeRunner` + `CanaryScanner` test suite (zero AGPL dependencies).

use klavidor_agent_client::ClientError;
use klavidor_agent_ipc::ErrorCode;
use klavidor_agent_policy::presets;
use klavidor_agent_testkit::{CanaryScanner, FakeDecisionMode, FakeRunner};

#[tokio::test]
async fn apache_fake_runner_enforces_policy_and_narrowing() {
    let fake = FakeRunner::start().await.expect("start fake");
    fake.add_grant(presets::builtin_preset("github-releases-v1", "github").expect("preset"));

    let client = fake.connect("ci-agent").await.expect("connect");
    let grants = client.list_allowed().await.expect("list");
    assert_eq!(grants.len(), 1);

    let h = client.http("github", "Check issues", None).await.expect("open");
    let ok = h
        .fetch("GET", "https://api.github.com/repos/acme/app/issues", &[], &[])
        .await
        .expect("get ok");
    assert_eq!(ok.status, 200);

    // Blocked path rejected by real `policy1`!
    let blocked = h
        .fetch("POST", "https://api.github.com/user/keys", &[], b"{}")
        .await
        .expect_err("blocked");
    assert!(matches!(blocked, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));

    // Read-only narrowing blocks writes
    fake.set_mode(FakeDecisionMode::ApproveReadOnly);
    let ro = client.http("github", "Read only", None).await.expect("open ro");
    assert_eq!(ro.effective_scope().budgets.max_writes, 0);

    let scanner = CanaryScanner::new(&[b"ghp_fake_canary_secret_123456"]);
    scanner.assert_clean("clean response", &ok.body);
}
