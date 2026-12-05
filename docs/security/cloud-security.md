# Cloud security (P17)

Status: **built, integration `MOCKED`** ([ADR-028](../Decision.md), accepted 2026-11-26). It has only ever run against `moto`; it may not be called implemented until it has run against a real account the owner designates. Off by default.

## 1. What it does

Read-only configuration checks against **one AWS account** the operator is authorized to assess, feeding the existing finding, evidence, risk and report pipeline.

Not in scope: other providers, any write call, reading object or secret *contents*, exploitation, cross-account discovery, API calls chosen by a model.

## 2. Scope rule (safety-critical)

| Field | Meaning |
|---|---|
| `rule_type` | `aws_account` |
| `pattern` | exactly 12 digits; no wildcard |
| `regions` | explicit list, for example `eu-west-1,us-east-1`; no "all". Required on an include; omitted on an exclude means the whole account |

Rules, extending [Guardrail §2](../Guardrail.md#2-scope-mandatory-default-deny):

1. Default-deny. No `aws_account` rule means no cloud call.
2. Network rules never authorize cloud calls, and cloud rules never authorize network connections. Cloud destinations have their own namespace, `aws:<account>:<region|global>`, which only `aws_account` rules match.
3. **Identity check before anything else:** `sts:GetCallerIdentity` must return the authorized account. If it differs or fails, the run stops with no further calls and is recorded as a scope denial.
4. Every region whose API is called must be listed. Global calls (identity, IAM, the bucket list) are allowed once the account matches. A bucket in an unlisted region is recorded `out_of_scope`; only its location is read.
5. A security group owned by another account is recorded `out_of_scope`.
6. Exclusions win. Approval keeps the existing separation of duties.
7. An `aws_account` target takes only these rules, names one account and has no entry point. Other targets take none of them.

Storage: migration `0007_cloud_scope` (`scope_rules.regions` plus two CHECKs).

## 3. Credentials

- From the standard AWS chain (environment, profile, assumed role through a profile). Nothing in OffensiveX stores, returns, logs or prints them.
- Expected policy: read-only, no broader than AWS's `SecurityAudit`. The code does not rely on that: it keeps its own allowlist.
- Settings: `OFFENSIVEX_CLOUD_ENABLED` (default `false`). There is no role setting.
- Install: `pip install -e "backend[cloud]"`. Without it the checks fail closed.
- Ignored: endpoint overrides in the environment or the AWS config file, and extra SDK data paths (`AWS_DATA_PATH`, `~/.aws/models`). Only the data shipped with boto3 and botocore is loaded.
- The AWS library loggers (`botocore`, `boto3`, `s3transfer`, `urllib3`) are held at `WARNING` or higher: their debug output includes the session token.
- **Still honoured:** `HTTPS_PROXY` and `AWS_CA_BUNDLE`. Together they would let whoever controls the server environment read the traffic, including the session token.

## 4. Calls and checks

Every call passes one function that refuses anything not on its list before a client is built: `sts:GetCallerIdentity`, `s3:ListBuckets`, `s3:GetBucketLocation`, `s3:GetPublicAccessBlock`, `s3control:GetPublicAccessBlock`, `ec2:DescribeSecurityGroups`, `iam:GetAccountSummary`.

| Check | Finding when | Severity (fixed, not CVSS) |
|---|---|---|
| `cloud_s3_check` | a public-access-block flag is off at **both** bucket and account level | medium |
| `cloud_sg_check` | `0.0.0.0/0` or `::/0` reaches port 22 or 3389 | high |
| `cloud_iam_check` | root has no MFA, or has access keys | high |

A finding says what is configured, not that anything was exploited or is reachable. A refused or failed call, or a listing that cannot be finished, is "not checked" and the assessment ends `completed_with_errors`; it never reads as a pass. Unchecked resources, and the checks a stopped run did not finish, are listed under the report's **Coverage** section.

## 5. Pipeline

- Deterministic: no agent and **no model**. The report's AI summary is skipped for cloud assessments (`reason: cloud_assessment`), so account data is not sent to an LLM.
- Runs through the Tool Registry (scope check and `ToolExecution` audit row per check), each rated `PASSIVE`.
- Resources become `cloud_resource` assets; results become an observation, a finding and evidence tied to the tool execution.
- Findings stop at **`SUSPECTED`**. No validation check exists, and an analyst override needs `INVESTIGATING`, so **they cannot currently be confirmed**.
- No attack-graph rule for cloud findings. "No path" does not mean safe.

## 6. Using it

```
offensivex target create --name acct --type aws_account
offensivex authorization submit acct --include aws_account:123456789012@eu-west-1 --attestation "..." --valid-days 1
offensivex authorization approve acct 1        # a different user
offensivex assessment create acct
offensivex assessment run <id> --wait          # needs OFFENSIVEX_CLOUD_ENABLED=true; no LLM needed
```

The dashboard accepts the target type and the rule, and shows regions. It has no cloud filter on assets.

## 7. Not done

- Never run against real AWS. `moto` does not reproduce IAM permission errors, throttling or every response shape.
- No real account has been designated, and no one has been named to approve it.
- The authorization is re-read only between the three checks: a revocation during one check takes effect at the next.
- There is no budget on the number of buckets, the number of calls or the total time of a run.
