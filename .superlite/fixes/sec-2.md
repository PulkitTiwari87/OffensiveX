# sec-2 · tier 1 · round 1 · FIXED
Goal: no INVESTIGATING without a re-check
Where: backend/src/offensivex/agents/investigation.py run_investigation_agent
Changed: SUSPECTED -> INVESTIGATING only in on_tool_result when the condition holds; pipeline.py needed no change; test_phase10 evidence-required test now sets INVESTIGATING directly
Tried and failed: none
Evidence: backend/tests/integration/test_phase9_investigation_agent.py failed-investigation test
Next: docs/agents/investigation-agent.md may describe the old timing
