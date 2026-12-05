# Security Assessment Report — 00000000-0000-0000-0000-000000000001

## Executive Summary
_An AI-generated summary was requested but could not be produced; see the report's provenance. All sections below are unaffected._

## Scope
Target: lab &lt;script\>alert\(1\)&lt;/script\> \[x\]\(http://evil\.invalid\) \*\*bold\*\* \`tick\` \| pipe
\# heading
\=\=\=
\~\~\~
Entry point: `http://lab\.example\.test:8443/`

- include: `lab\.example\.test` (domain), ports: 8443
- exclude: `http://lab\.example\.test/&lt;script\>alert\(1\)&lt;/script\> \[x\]\(http://evil\.invalid\) \*\*bold\*\* \`tick\` \| pipe
\# heading
\=\=\=
\~\~\~` (url_prefix), ports: all ports

## Attack Surface
- endpoint: http://lab\.example\.test/&lt;script\>alert\(1\)&lt;/script\> \[x\]\(http://evil\.invalid\) \*\*bold\*\* \`tick\` \| pipe
\# heading
\=\=\=
\~\~\~

## Technologies
- None recorded. This is not a clean result: no software version was fingerprinted, so none was checked.

## Coverage
- Unsuccessful tool execution: http\_probe: killed x2
- Crawl gaps: none recorded.

## Findings
- None. No finding was recorded. This is not a clean result.
  - Assessment status: completed\_with\_errors
  - Failed stage: recon: &lt;script\>alert\(1\)&lt;/script\> \[x\]\(http://evil\.invalid\) \*\*bold\*\* \`tick\` \| pipe \# heading \=\=\= \~\~\~
  - Some parts were not, or may not have been, checked; see ## Coverage and any failed stage above.

## Confirmed Vulnerabilities
- None.

## Evidence
## Attack Paths
- None. No path found does not mean safe. This is not a clean result.
  - Assessment status: completed\_with\_errors
  - Failed stage: recon: &lt;script\>alert\(1\)&lt;/script\> \[x\]\(http://evil\.invalid\) \*\*bold\*\* \`tick\` \| pipe \# heading \=\=\= \~\~\~
  - Some parts were not, or may not have been, checked; see ## Coverage and any failed stage above.

## Risk Analysis
- critical: 0
- high: 0
- medium: 0
- low: 1

## Remediation
- None.

## Technical Appendix
- Risk model version: `risk_model_v2`
- Agent runs: 2