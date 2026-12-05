# Source tree and container image scanning

Status: **IMPLEMENTED** for the permission, Hadolint, Checkov and Syft (ADR-033; real local runs 2026-11-27 on Docker Desktop for Windows with synthetic files). Not run: native Linux, a large image, GitHub Actions. Follows the cloud pattern ([cloud-security.md](cloud-security.md)): a new target and rule type, a deterministic run with no LLM or agent, default-deny.

Owner decision (2026-11-27): source code comes from an operator-configured folder on the server. No upload, no Git clone. Images are named by exact digest, must already be on the machine, and are never pulled.

## Operator switches (both off by default)

| Setting | Meaning |
|---|---|
| `OFFENSIVEX_SOURCE_ROOT` | One absolute folder. Unset, missing or a filesystem root: source scanning is off |
| `OFFENSIVEX_ALLOW_IMAGE_SCANS` | `false` by default. Local images may belong to other projects |

A switch that is off refuses at authorization submission, at assessment creation, before a run and at every tool call. A run that meets such a refusal ends the assessment as `failed` (the API answers 503).

### The root is part of the permission

A `source_tree` authorization records the resolved root at submission. The API response, CLI and dashboard show it to whoever approves. Approval, assessment creation, a run and every tool call refuse when the configured root now resolves elsewhere or when the record has no root (made before migration `0011`): submit a new authorization. The resolved strings are compared exactly: resolving gives the on-disk case on Windows too, so differently cased spellings of one folder match, while two folders of a case-sensitive directory do not. The copy resolves the root once and requires that result to be the approved one, so a link retargeted after the check is refused. The binding is by path, not by folder identity.

## Scope

| Target type | Rule type | Pattern | Excludes |
|---|---|---|---|
| `source_tree` | `source_tree` | Relative path under the root with `/` separators, segments of `[A-Za-z0-9._-]`, never `.`, `..` or `.git` (any case) | Sub-paths of the same form, enforced by leaving them out of the copy |
| `container_image` | `container_image` | `name@sha256:<64 hex>` or the image id `sha256:<64 hex>`. No tags | Not allowed (nothing smaller than an image can be left out) |

A target of one of these types takes only its own rule type and no ports, regions or entry point; other targets take none of these. An authorization has exactly one include rule. Approval, validity window, revocation and the unenforceable-exclude rule (ADR-032) apply unchanged. Scope Guard destinations are `src:<relative path>` and `img:<reference>`; only the matching rule type matches them, and a network or cloud rule never does.

## Getting data to a tool

The live folder is never mounted. For each tool call:

1. Resolve `<root>/<path>`; refuse unless it is still inside the resolved root.
2. Copy regular files into a new temporary folder. Symlinks, junctions and other reparse points are skipped, never followed. Hard-linked files (more than one name) are skipped as `hard_link`: another name may lie outside the scope. Excluded sub-paths are skipped. `.git` is skipped, and a path naming a `.git` folder is refused.
3. Caps: 20,000 files, 200 MB in total, 5 MB per file, 100,000 directory entries listed and 120 seconds of copying. Skipped counts are recorded (`entry_cap` and `deadline` stop the copy and count once); a run with nothing to scan is an error, not a clean result.
4. Mount that copy read-only into a container with **no network**, a read-only root filesystem, dropped capabilities and resource limits. Delete the copy on every path.

For an image: check it exists locally (never pull), export it with `docker image save` to a temporary file (size cap 2 GB), mount that file read-only. The Docker socket is never mounted into a container.

## What is stored

Source files may contain secrets. Stored: file path relative to the scanned folder, line number, rule id, a fixed description, and from Syft the name, version and type of each package (capped at 200, 100 and 50 characters and 5,000 packages, truncation marked). Each of the three is checked first; a value with a URL, user information or any other unexpected character, one over its cap (which also marks the inventory truncated), or one holding a known token shape (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-`, `xox?-`, `AKIA`/`ASIA` key ids, JWTs) is replaced as a whole by `(withheld)` and counted. After an epoch `N:` the rest must look like a version, which withholds most `1234:password` values. Never file contents, matched lines, environment values or raw tool output. Package names and versions are text from untrusted files: **arbitrary secrets cannot be recognised**. One written as a plain name or version, with no known shape (including something like `1234:5ecret`), is stored. Tool output is untrusted: size-capped and parsed defensively; nothing from it reaches an LLM.

## The run

`services/code_run.py`: deterministic, no agent, no LLM, no network, every call through the Tool Registry. A source tree gets Hadolint, Checkov, then Syft; an image gets Syft. Each call makes its own copy or export. A switch that is off refuses the run (API: 503) and every tool call. A scope refusal ends the run as `failed`.

Containers: Hadolint and Syft pinned by digest, Checkov the locally built `offensivex-checkov:3.4.11`; `--pull never`, no network, read-only root filesystem, one read-only input mount, tmpfs `/tmp`, user 65534, all capabilities dropped, memory (Hadolint 256 MB, Checkov 1 GB, Syft 2 GB), CPU, process and time limits (120 s, 300 s, 600 s).

Repository files cannot change Hadolint or Syft, checked against the real images: both read configuration from their working directory, which is never the scanned tree, and Hadolint runs with `--disable-ignore-pragma`. Checkov needs more care (below).

Anything that was not checked makes the run `completed_with_errors`: a tool that failed, timed out or produced unusable or over-long output; a truncated inventory or dropped unusable entries; an image in which no package was recognised (for a source tree this is a stated coverage note instead); no Dockerfile; a Dockerfile that did not parse (`DL1000`); a Checkov check that a file asks to skip, or anything else Checkov did not read or evaluate (below); files left out of the copy (except `.git` and excluded sub-paths, which are only counted). The report's Coverage section lists these and the skip counts.

## Checks

| Tool | Input | Result |
|---|---|---|
| Hadolint | `Dockerfile`, `Containerfile`, either with a `.`, `-` or `_` suffix, `*.dockerfile`, `*.containerfile`. Names ending `.md`, `.txt`, `.rst`, `.json`, `.yaml`, `.yml` or `.dockerignore` are not linted and are named in the report | Findings only for `DL3002` (runs as root), `DL3004` (sudo), `DL3006` and `DL3007` (unpinned base image), `DL3020` (`ADD` instead of `COPY`). Other rules are counted, not recorded |
| Syft | Tree or image | Package inventory (name, version, type), in the report. Not a finding: there is no vulnerability database. Its file catalogers are off |
| Checkov 3.4.11 | Terraform (`.tf`, `.hcl` other than the lock file) and Kubernetes manifests (`.yaml`, `.yml`, `.json`) | Findings only for the 12 checks below. Other failed or skipped results are counted |

A file or image is a `code_artifact` asset (migration `0010`; no earlier type described one). One finding per file and rule, with one evidence item per line. Investigation and Validation refuse these findings.

Findings are `SUSPECTED` and stay there until an analyst decides (no validation check). Severity comes from a fixed table of ours, not from a score. Each has evidence (the tool execution plus file, line and rule). No attack-graph edge: a configuration weakness in a file is not an observed route.

## Checkov

Checks with findings (our titles and severities, `adapters/checkov_scan.py`): `CKV_AWS_17` (public RDS), `20` and `57` (public S3 ACL read, write), `24` and `25` (SSH, RDP open to everyone), `62` (full administrative IAM policy); `CKV_K8S_16` (privileged), `17`, `18`, `19` (host PID, IPC, network), `20` (privilege escalation), `27` (Docker socket). Stored: check id, relative path and the first line of the resource. No resource name, and nothing of Checkov's `code_block`, entity, tags, suppress comment or text.

**Invocation.** `--directory=/in/src --framework terraform kubernetes --skip-download --download-external-modules false --output json --compact`, update check off, working directory and `HOME` on the empty `/tmp`, no network. Checkov 3.4.11 loads `.checkov.yaml`/`.yml` from the scanned folder, including `external-checks-dir`, which **runs Python from the tree**, when the folder is passed as `-d X` or `--directory X` or is the working directory; `--config-file` does not prevent it. The single token `--directory=X` does. This rests on a quirk of this version: the real-image test plants configuration, baseline, `.env` and `.checkov/` files and must pass after any version change.

**Skips.** `checkov:skip=` comments and `checkov.io/skip` annotations cannot be turned off, and a skipped check is **not evaluated**. It is therefore **never a finding**: nothing shows the weakness is there. For a check in the table the report's Coverage section lists the file, line and check id as "skipped by the file, not checked" (never the comment text), and the run is `completed_with_errors`. Skips of other checks are only counted.

**What Checkov leaves out silently**, each a gap naming the files: hidden files and folders, `.terraform`, `node_modules`, `.serverless`; upper-case extensions, `.tf.json`, `.tofu`; a module that is remote or not a folder of the copy; Terraform files present with none evaluated. Also gaps: parse errors, a result naming no file of the copy, a timeout, over-long output, an unknown JSON shape, a missing image (with the build command). No readable Terraform or manifest at all is a coverage note and starts no container.

**Every object, not only every file.** One result in a file says nothing about the rest of it, so a file is also a gap when:

- A YAML or JSON document that mentions both `apiVersion` and `kind` has no result of its own (one result line confirms one document). Seen with Checkov 3.4.11: only `generateName`, no `metadata`, two documents of the same kind and name (both are reported at the last one's lines), a top-level JSON array, broken YAML, and kinds with no check (`Namespace`, custom resources, kustomizations, Helm templates). A repository holding such files is never a complete run.
- A document may hold several objects (`List` kinds, a root-level `items` key, a top-level array or sequence, a root behind a tag or anchor): it is never confirmed, even with results. In a flow or JSON document any `items` key counts, so some ordinary JSON manifests are listed.
- The word `List` appears anywhere in a manifest file, comments included: Checkov 3.4.11 puts the items of a `kind: List` in its place, and there are too many ways to write one, so no document of that file is confirmed.
- A Terraform `resource` block has no result starting on its line, and its type is one our checks cover or got a result elsewhere (two blocks with the same address in one file: only the last is evaluated).
- A Terraform file cannot be followed to its end (an unclosed string, comment, heredoc or brace).

The words (`apiVersion`, `kind`, `List`) are looked for both in the text as written and after undoing `\x`, `\u` and `\U` escapes of ASCII letters and escaped line breaks, in UTF-8, or UTF-16 and UTF-32 with a byte order mark. A file that only mentions `apiVersion` and `kind` (not a manifest) is listed too.

**Encodings.** Checkov guesses the encoding of a file that is not UTF-8, and we do not guess. Seen on the real image: it reads UTF-16 and UTF-32 without a byte order mark, and Latin-1; and a UTF-16 byte order mark followed by plain bytes and a `coding: latin-1` line is read as Latin-1. So a Terraform or manifest-extension file that is not strict UTF-8 (with or without its byte order mark), or that holds a NUL byte, is a gap, whatever it seems to contain and whatever byte order mark it starts with. It is still handed to Checkov (counted with the Terraform files or manifests), so what Checkov finds in it is recorded. In a hidden or unread folder, or with an unread form, it is listed under that reason instead.

**Caps.** At most 2,000 documents or resource blocks of one file, and 20,000 of one run, are held for the comparison with Checkov's results. A file over either is a gap (which files exceed the run cap depends on the order of the walk); Checkov still reads it.

**Reading the files.** This happens in the server process, so it is one linear pass with no YAML or HCL parser: comments, strings, templates and heredocs are followed in Terraform (a module label may be bare, and every `source` inside a module block must be a literal local path). It is linear but not free: a few seconds for a hostile 5 MB file, with no overall time limit across files.

**Limits.** The reading is ours, not Checkov's or Terraform's parser. A single check that fails inside Checkov is not detected. Terraform files with nothing to check (variables, outputs) are not listed as unchecked, nor are resource types no check of ours covers and that got no result anywhere. Line ranges are matched to what 3.4.11 was seen to report; the real-image tests must pass after a version change.

**Known open.** A `Deployment` named only by `generateName`, with pod template labels, crashes Checkov's Kubernetes runner, which then hangs until the 300 s limit: the whole Checkov result is lost (a gap, never a clean result). Checkov does not merge Terraform `*_override.tf` files, so a finding can name a value that an override file changes. With two Kubernetes documents of the same kind and name, a finding from the first one carries the last one's line (the file is also a gap). `CKV_AWS_20` and `57` are reported on `aws_s3_bucket`: an `aws_s3_bucket_acl` whose bucket is not in the tree gets neither a finding nor a gap from them.

## Not covered

Vulnerability matching of packages (needs Trivy, Grype or OSV databases, not approved), secret scanning, Opengrep, scanning running containers.

Known limits: Syft leaves out a manifest it cannot parse without saying so, so an inventory is never proof of completeness. A large image may exceed the memory limit and is then recorded as not checked. Tool output is capped while it streams (see [../tools/sandbox.md](../tools/sandbox.md)). The dashboard has no form or view for these target types, beyond showing the bound root on a scope.

Known open: someone who can write under the source root, or move it, can change what is there between a check and the use that follows (not prevented). Concurrent image exports are not limited. The copy deadline is checked between entries only.

## Downgrade

Downgrading migration `0010` deletes `code_artifact` assets with their findings, cancels unfinished source and image assessments, revokes their approved authorizations and rejects their pending ones: older code would hand such targets to the LLM agents.
